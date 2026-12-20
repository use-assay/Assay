package eval

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/sep1"
	"github.com/use-assay/assay/internal/stellarexpert"
)

// fixtureTime is the capture instant used for fixture replay. A live scan
// records a separate completion time per source; a replay has no latency, so
// every source answers at the same instant — which is what the capture itself
// looked like. It is excluded from evidence_hash, so the exact value does not
// affect any recorded hash.
var fixtureTime = time.Date(2026, 8, 10, 0, 0, 0, 0, time.UTC)

// LoadSubject rebuilds a mechanics.Subject from captured fixtures, using the
// same decoders the live fetchers use. Nothing here touches the network.
//
// This is the single loader for the labelled corpus: the eval tests and the
// eval command both call it, so a fixture that parses for one parses for the
// other, and a result cannot drift because a third-party API had a bad day.
//
// Each consumed source has three expressible states, and the fixture format
// must be able to state all three:
//
//   - valid      — the payload file is present (stellar.toml, directory.json,
//     blocked.json): the source answered.
//   - missing    — no payload file and no error marker: the source was not
//     consulted. In a fixture set every source is always consulted, so this
//     state exists only where the live scanner itself skips a fetch (a
//     blocklist lookup needs a home_domain).
//   - unavailable — an error marker is present (stellar.toml.status,
//     directory.err, blocked.err): the source was consulted and failed, and
//     the loader sets the matching *Err field. The marker's trimmed text is
//     what the live fetcher would have recorded verbatim — an HTTP status
//     number for a status failure, or any error text for a transport failure.
//
// The unavailable state is the one that matters for the corpus (#111): without
// it, a subject whose reputation source was unreachable is indistinguishable
// from one whose fixture was simply never captured, so the degraded-scan
// behaviour the engine must have cannot be exercised from the labelled set.
func LoadSubject(fixturesDir, dir string) (*mechanics.Subject, error) {
	base := filepath.Join(fixturesDir, dir)

	var stat horizon.AssetStat
	if err := readJSON(filepath.Join(base, "asset.json"), &stat); err != nil {
		return nil, err
	}
	s := &mechanics.Subject{
		Asset:         mechanics.Asset{Code: stat.AssetCode, Issuer: stat.AssetIssuer},
		Stat:          &stat,
		StatFetchedAt: fixtureTime,
		StatLedger:    stat.LatestLedger,
		ScannedAt:     fixtureTime,
	}

	// If the fixture's metadata.json explicitly declares testnet, stamp
	// Network so testnet-specific rules (horizon URLs, not-applicable
	// reputation sources) run on testnet corpus subjects. Pubnet subjects keep
	// Network empty so pre-network-binding fixture hashes remain unchanged.
	var meta struct {
		Network string `json:"network"`
	}
	if err := readJSON(filepath.Join(base, "metadata.json"), &meta); err == nil && meta.Network == "testnet" {
		s.Network = horizon.TestNet
	}

	// account.json is required unless an account.404 marker is present, which
	// signals that the issuer account has been merged (the live scanner would
	// receive a 404 from /accounts and set IssuerMerged=true).
	var acct horizon.Account
	acctPath := filepath.Join(base, "account.json")
	if err := readJSON(acctPath, &acct); err == nil {
		s.Issuer = &acct
		s.IssuerFetchedAt = fixtureTime
		s.IssuerLedger = acct.LatestLedger
	} else if _, ok := readErrMarker(filepath.Join(base, "account.404")); ok {
		s.IssuerMerged = true
	} else {
		return nil, err
	}

	homeDomain := s.HomeDomain()
	if homeDomain != "" {
		s.TomlURL = sep1.URLFor(homeDomain)
		s.TomlAttemptedAt = fixtureTime
	}
	if b, err := os.ReadFile(filepath.Join(base, "stellar.toml")); err == nil {
		doc, err := sep1.Parse(b)
		if err != nil {
			return nil, fmt.Errorf("parse %s stellar.toml: %w", dir, err)
		}
		doc.URL = s.TomlURL
		s.Toml = doc
	} else if msg, ok := readErrMarker(filepath.Join(base, "stellar.toml.status")); ok {
		s.TomlErr = "status " + msg
	} else if msg, ok := readErrMarker(filepath.Join(base, "stellar.toml.err")); ok {
		s.TomlErr = msg
	}

	s.DirectoryURL = "https://api.stellar.expert/explorer/directory/" + stat.AssetIssuer
	s.DirectoryAttemptedAt = fixtureTime
	if _, err := os.Stat(filepath.Join(base, "directory.json")); err == nil {
		var e stellarexpert.DirectoryEntry
		if err := readJSON(filepath.Join(base, "directory.json"), &e); err != nil {
			return nil, err
		}
		s.Directory = &e
		s.DirectoryFetchedAt = fixtureTime
	} else if msg, ok := readErrMarker(filepath.Join(base, "directory.err")); ok {
		s.DirectoryErr = msg
	}
	s.BlockedURL = "https://api.stellar.expert/explorer/directory/blocked-domains/"
	if homeDomain != "" {
		s.BlockedURL += homeDomain
	} else {
		// No domain to key the blocklist on: mirror the live scanner so a
		// no-home_domain fixture exercises the same path production does.
		s.BlockedSkipped = "the issuer advertises no home_domain to key the lookup on"
	}
	s.BlockedAttemptedAt = fixtureTime
	if _, err := os.Stat(filepath.Join(base, "blocked.json")); err == nil {
		var b stellarexpert.BlockedDomain
		if err := readJSON(filepath.Join(base, "blocked.json"), &b); err != nil {
			return nil, err
		}
		s.Blocked = &b
		s.BlockedFetchedAt = fixtureTime
	} else if msg, ok := readErrMarker(filepath.Join(base, "blocked.err")); ok {
		s.BlockedErr = msg
	}

	// The SAC admin (#356) has the same three expressible states. A payload file
	// means it was read; there is no error-marker form because a fixture that
	// wants the unread case simply omits the file, and the live scanner records
	// the RPC failure in Subject.SACAdminErr.
	if _, err := os.Stat(filepath.Join(base, "sac-admin.json")); err == nil {
		var a struct {
			Admin  string `json:"admin"`
			SAC    string `json:"sac"`
			URL    string `json:"url"`
			Ledger int64  `json:"ledger"`
		}
		if err := readJSON(filepath.Join(base, "sac-admin.json"), &a); err != nil {
			return nil, err
		}
		s.SACAdmin = a.Admin
		s.SACAddress = a.SAC
		s.SACAdminURL = a.URL
		s.SACAdminLedger = a.Ledger
		s.SACAdminAttemptedAt = fixtureTime
		s.SACAdminFetchedAt = fixtureTime
	}

	// StellarExpert's asset metadata follows the same three-state format as
	// the other reputation sources: a payload file means the endpoint
	// answered, an error marker means the fetch was consulted and failed, and
	// neither means the source was not consulted. The URL and the attempt time
	// are always recorded, mirroring the live scanner, which always knows
	// where it would have asked.
	s.ExpertAssetURL = "https://api.stellar.expert/explorer/public/asset/" + stat.AssetCode + "-" + stat.AssetIssuer
	s.ExpertAssetAttemptedAt = fixtureTime
	if _, err := os.Stat(filepath.Join(base, "stellar-expert-asset.json")); err == nil {
		var a stellarexpert.Asset
		if err := readJSON(filepath.Join(base, "stellar-expert-asset.json"), &a); err != nil {
			return nil, err
		}
		s.ExpertAsset = &a
		s.ExpertAssetFetchedAt = fixtureTime
	} else if msg, ok := readErrMarker(filepath.Join(base, "stellar-expert-asset.err")); ok {
		s.ExpertAssetErr = msg
	}
	return s, nil
}

// readErrMarker reads a source's error marker file. An empty or whitespace
// marker is treated as absent rather than as an empty error: an error with no
// text cannot be recorded verbatim, and silently producing an empty *Err would
// be indistinguishable from "answered, not listed" — the exact collapse this
// format exists to prevent.
func readErrMarker(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	msg := strings.TrimSpace(string(b))
	if msg == "" {
		return "", false
	}
	return msg, true
}

func readJSON(path string, out any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}
