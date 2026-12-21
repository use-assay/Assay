// Package archive reads a Stellar history archive checkpoint independently of
// Horizon, verifies bucket-file hashes, and extracts an issuer account's
// authorization flags as of a past ledger (#627).
package archive

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/use-assay/assay/internal/differential"
	"github.com/use-assay/assay/internal/horizon"
)

// Checkpoint returns the checkpoint ledger that contains ledger. Stellar
// checkpoints cover 64 ledgers and end at ledger%64 == 63.
func Checkpoint(ledger uint32) uint32 { return ledger | 63 }

// HistoryDir is the archive path of the checkpoint directory.
func HistoryDir(checkpoint uint32) string {
	h := fmt.Sprintf("%08x", checkpoint)
	return fmt.Sprintf("history/%s/%s/%s/%s/checkpoint-%s", h[0:2], h[2:4], h[4:6], h[6:8], h)
}

// LedgerHeaderFile is the archive path of the checkpoint ledger header.
func LedgerHeaderFile(checkpoint uint32) string {
	return HistoryDir(checkpoint) + "/ledger-" + fmt.Sprintf("%08x", checkpoint) + ".xdr"
}

// VerifyBucketHash checks that data hashes to the hash in a bucket-<64hex>
// file name. A bucket file that does not match its name is refused.
func VerifyBucketHash(name string, data []byte) error {
	if !strings.HasPrefix(name, "bucket-") {
		return fmt.Errorf("archive: %q is not a bucket file", name)
	}
	want := strings.TrimPrefix(name, "bucket-")
	if len(want) != 64 {
		return fmt.Errorf("archive: malformed bucket name %q", name)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("archive: bucket %s hashes to %s", want, got)
	}
	return nil
}

// LedgerHeader is the subset of a checkpoint ledger header needed for
// point-in-time verification.
type LedgerHeader struct {
	LedgerSeq      uint32
	BucketListHash [32]byte
}

// ParseLedgerHeader decodes the header prefix through bucketListHash.
func ParseLedgerHeader(data []byte) (LedgerHeader, error) {
	r := &xdrReader{b: data}
	if _, err := r.u32(); err != nil { // ledgerVersion
		return LedgerHeader{}, fmt.Errorf("archive: ledger header: %w", err)
	}
	if err := r.skip(32); err != nil { // previousLedgerHash
		return LedgerHeader{}, fmt.Errorf("archive: ledger header: %w", err)
	}
	if err := r.skip(32); err != nil { // txSetHash
		return LedgerHeader{}, fmt.Errorf("archive: ledger header: %w", err)
	}
	if err := r.skip(8); err != nil { // closeTime
		return LedgerHeader{}, fmt.Errorf("archive: ledger header: %w", err)
	}
	n, err := r.u32()
	if err != nil {
		return LedgerHeader{}, fmt.Errorf("archive: ledger header upgrades: %w", err)
	}
	if n > 16 {
		return LedgerHeader{}, fmt.Errorf("archive: ledger header: unreasonable upgrades count %d", n)
	}
	for i := uint32(0); i < n; i++ {
		l, err := r.u32()
		if err != nil {
			return LedgerHeader{}, fmt.Errorf("archive: ledger header upgrade: %w", err)
		}
		if err := r.skip(int(l)); err != nil {
			return LedgerHeader{}, fmt.Errorf("archive: ledger header upgrade: %w", err)
		}
	}
	extType, err := r.u32()
	if err != nil {
		return LedgerHeader{}, fmt.Errorf("archive: ledger header ext: %w", err)
	}
	if extType == 1 {
		if err := skipPublicKey(r); err != nil {
			return LedgerHeader{}, fmt.Errorf("archive: ledger header ext signature: %w", err)
		}
		l, err := r.u32()
		if err != nil {
			return LedgerHeader{}, fmt.Errorf("archive: ledger header ext signature: %w", err)
		}
		if err := r.skip(int(l)); err != nil {
			return LedgerHeader{}, fmt.Errorf("archive: ledger header ext signature: %w", err)
		}
	}
	if err := r.skip(32); err != nil { // txSetResultHash
		return LedgerHeader{}, fmt.Errorf("archive: ledger header: %w", err)
	}
	hash, err := r.bytes(32)
	if err != nil {
		return LedgerHeader{}, fmt.Errorf("archive: ledger header bucketListHash: %w", err)
	}
	seq, err := r.u32()
	if err != nil {
		return LedgerHeader{}, fmt.Errorf("archive: ledger header ledgerSeq: %w", err)
	}
	var out LedgerHeader
	copy(out.BucketListHash[:], hash)
	out.LedgerSeq = seq
	return out, nil
}

// FindAccountFlags scans a verified LIVE bucket stream for the issuer account
// entry and decodes its authorization flags with differential.ParseAccountFlags.
func FindAccountFlags(bucket []byte, issuer string) (horizon.Flags, bool, error) {
	key, err := decodeAccountID(issuer)
	if err != nil {
		return horizon.Flags{}, false, err
	}
	pattern := make([]byte, 40)
	copy(pattern[8:], key)
	for i := 0; i+40 <= len(bucket); i++ {
		if string(bucket[i:i+40]) != string(pattern) {
			continue
		}
		flags, err := differential.ParseAccountFlags(bucket[i:])
		if err == nil {
			return flags, true, nil
		}
	}
	return horizon.Flags{}, false, nil
}

// Client fetches archive files.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

// Fetch returns the bytes of one archive file, refusing a non-200 answer.
func (c *Client) Fetch(ctx context.Context, path string) ([]byte, error) {
	base := strings.TrimRight(c.BaseURL, "/")
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+strings.TrimLeft(path, "/"), nil)
	if err != nil {
		return nil, fmt.Errorf("archive: request %s: %w", path, err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("archive: GET %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("archive: GET %s: HTTP %d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, fmt.Errorf("archive: read %s: %w", path, err)
	}
	return body, nil
}

var bucketHref = regexp.MustCompile(`bucket-[0-9a-f]{64}`)

// ListBuckets reads the checkpoint directory index and returns bucket names.
func (c *Client) ListBuckets(ctx context.Context, checkpoint uint32) ([]string, error) {
	data, err := c.Fetch(ctx, HistoryDir(checkpoint)+"/")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range bucketHref.FindAllString(string(data), -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("archive: checkpoint %08x lists no bucket files", checkpoint)
	}
	return out, nil
}

// FlagsAtLedger verifies the checkpoint header and bucket hashes, then finds
// the issuer account entry and returns its flags as of that checkpoint.
func (c *Client) FlagsAtLedger(ctx context.Context, ledger uint32, issuer string) (horizon.Flags, LedgerHeader, error) {
	cp := Checkpoint(ledger)
	headerData, err := c.Fetch(ctx, LedgerHeaderFile(cp))
	if err != nil {
		return horizon.Flags{}, LedgerHeader{}, err
	}
	header, err := ParseLedgerHeader(headerData)
	if err != nil {
		return horizon.Flags{}, LedgerHeader{}, err
	}
	buckets, err := c.ListBuckets(ctx, cp)
	if err != nil {
		return horizon.Flags{}, LedgerHeader{}, err
	}
	for _, name := range buckets {
		data, err := c.Fetch(ctx, HistoryDir(cp)+"/"+name)
		if err != nil {
			return horizon.Flags{}, header, err
		}
		if err := VerifyBucketHash(name, data); err != nil {
			return horizon.Flags{}, header, err
		}
		if flags, ok, err := FindAccountFlags(data, issuer); err != nil {
			return horizon.Flags{}, header, err
		} else if ok {
			return flags, header, nil
		}
	}
	return horizon.Flags{}, header, fmt.Errorf("archive: issuer account %s not found at checkpoint %08x", issuer, cp)
}

type xdrReader struct {
	b   []byte
	off int
}

func (r *xdrReader) bytes(n int) ([]byte, error) {
	if n < 0 || r.off+n > len(r.b) {
		return nil, fmt.Errorf("truncated XDR at offset %d", r.off)
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out, nil
}

func (r *xdrReader) skip(n int) error {
	if n < 0 || r.off+n > len(r.b) {
		return fmt.Errorf("truncated XDR at offset %d", r.off)
	}
	r.off += n
	return nil
}

func (r *xdrReader) u32() (uint32, error) {
	b, err := r.bytes(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func skipPublicKey(r *xdrReader) error {
	t, err := r.u32()
	if err != nil {
		return err
	}
	switch t {
	case 0, 1, 2:
		return r.skip(32)
	case 3: // signedPayload: key + payload
		if err := r.skip(32); err != nil {
			return err
		}
		n, err := r.u32()
		if err != nil {
			return err
		}
		return r.skip(int(n))
	default:
		return fmt.Errorf("unknown public key type %d", t)
	}
}

func decodeAccountID(issuer string) ([]byte, error) {
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(issuer)))
	if err != nil {
		return nil, fmt.Errorf("archive: decode issuer: %w", err)
	}
	if len(raw) < 33 || raw[0] != 6<<3 {
		return nil, fmt.Errorf("archive: %q is not a Stellar account ID", issuer)
	}
	return raw[1:33], nil
}

var _ = url.URL{}
