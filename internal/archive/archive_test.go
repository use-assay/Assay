package archive

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckpointBounds(t *testing.T) {
	for ledger, want := range map[uint32]uint32{1: 63, 63: 63, 64: 127, 127: 127, 128: 191} {
		if got := Checkpoint(ledger); got != want {
			t.Errorf("Checkpoint(%d) = %d, want %d", ledger, got, want)
		}
	}
	if got := LedgerHeaderFile(63); got != "history/00/00/00/3f/checkpoint-0000003f/ledger-0000003f.xdr" {
		t.Errorf("LedgerHeaderFile = %q", got)
	}
}

func TestVerifyBucketHashRejectsMismatch(t *testing.T) {
	data := []byte("bucket bytes")
	sum := sha256.Sum256(data)
	name := "bucket-" + hex.EncodeToString(sum[:])
	if err := VerifyBucketHash(name, data); err != nil {
		t.Fatalf("VerifyBucketHash(valid): %v", err)
	}
	if err := VerifyBucketHash(name, append([]byte(nil), "tampered"...)); err == nil {
		t.Fatal("VerifyBucketHash accepted content that does not match the name")
	}
}

func TestParseLedgerHeaderAndFlagsFromBucket(t *testing.T) {
	const issuer = "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"
	key, err := decodeAccountID(issuer)
	if err != nil {
		t.Fatal(err)
	}

	// LedgerHeader: version, prevHash, txSetHash, closeTime, upgrades(0),
	// ext(0), txSetResultHash, bucketListHash, ledgerSeq.
	var hdr []byte
	hdr = appendU32(hdr, 20)
	hdr = append(hdr, make([]byte, 32)...)
	hdr = append(hdr, make([]byte, 32)...)
	hdr = append(hdr, make([]byte, 8)...)
	hdr = appendU32(hdr, 0)
	hdr = appendU32(hdr, 0)
	hdr = append(hdr, make([]byte, 32)...)
	hdr = append(hdr, make([]byte, 32)...)
	hdr = binary.BigEndian.AppendUint32(hdr, 63)
	parsed, err := ParseLedgerHeader(hdr)
	if err != nil {
		t.Fatalf("ParseLedgerHeader: %v", err)
	}
	if parsed.LedgerSeq != 63 {
		t.Fatalf("ledgerSeq = %d, want 63", parsed.LedgerSeq)
	}

	// Minimal ACCOUNT LedgerEntryData for ParseAccountFlags: type=0, pubkey
	// type=0 + key, balance(8), seqNum(8), numSubEntries(4), inflationDest
	// present=0, flags=0b1010 (revocable|clawback), plus tail bytes.
	entry := make([]byte, 0, 120)
	entry = appendU32(entry, 0)
	entry = appendU32(entry, 0)
	entry = append(entry, key...)
	entry = append(entry, make([]byte, 8)...)
	entry = append(entry, make([]byte, 8)...)
	entry = appendU32(entry, 0)
	entry = appendU32(entry, 0) // inflationDest option absent
	entry = binary.BigEndian.AppendUint32(entry, 0b1010)
	entry = append(entry, make([]byte, 40)...)
	bucket := append([]byte("bucket prefix garbage"), entry...)
	flags, ok, err := FindAccountFlags(bucket, issuer)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("FindAccountFlags did not find the issuer entry")
	}
	if !flags.AuthRevocable || !flags.AuthClawbackEnabled || flags.AuthRequired {
		t.Fatalf("flags = %+v", flags)
	}
}

func TestFlagsAtLedgerFetchesAndVerifiesBuckets(t *testing.T) {
	const issuer = "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"
	key, _ := decodeAccountID(issuer)
	entry := make([]byte, 0, 100)
	entry = appendU32(entry, 0)
	entry = appendU32(entry, 0)
	entry = append(entry, key...)
	entry = append(entry, make([]byte, 8)...)
	entry = append(entry, make([]byte, 8)...)
	entry = appendU32(entry, 0)
	entry = appendU32(entry, 0)
	entry = binary.BigEndian.AppendUint32(entry, 2)
	entry = append(entry, make([]byte, 30)...)
	sum := sha256.Sum256(entry)
	bucketName := "bucket-" + hex.EncodeToString(sum[:])

	var hdr []byte
	hdr = appendU32(hdr, 20)
	hdr = append(hdr, make([]byte, 32+32+8)...)
	hdr = appendU32(hdr, 0)
	hdr = appendU32(hdr, 0)
	hdr = append(hdr, make([]byte, 32+32)...)
	hdr = binary.BigEndian.AppendUint32(hdr, 63)

	mux := http.NewServeMux()
	base := "/" + HistoryDir(63) + "/"
	mux.HandleFunc(base, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<a href="` + bucketName + `">bucket</a>`))
	})
	mux.HandleFunc("/"+LedgerHeaderFile(63), func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(hdr) })
	mux.HandleFunc(base+bucketName, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(entry) })
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := &Client{BaseURL: ts.URL, HTTPClient: ts.Client()}
	flags, header, err := client.FlagsAtLedger(t.Context(), 60, issuer)
	if err != nil {
		t.Fatalf("FlagsAtLedger: %v", err)
	}
	if header.LedgerSeq != 63 || !flags.AuthRevocable {
		t.Fatalf("header=%+v flags=%+v", header, flags)
	}
}

func appendU32(b []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(b, v) }

var _ = strings.Contains
