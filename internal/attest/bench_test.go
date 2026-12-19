package attest_test

import (
	"encoding/json"
	"testing"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/mechanics"
)

func BenchmarkPreimageEncode(b *testing.B) {
	rep := benchmarkReport()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := attest.Preimage(rep); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPreimageHash(b *testing.B) {
	rep := benchmarkReport()
	pre, err := attest.Preimage(rep)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = attest.HashPreimage([]byte(pre))
	}
}

func BenchmarkFromReport(b *testing.B) {
	rep := benchmarkReport()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := attest.FromReport(rep); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReportJSONEncode(b *testing.B) {
	rep := benchmarkReport()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := json.Marshal(rep); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkReport() *mechanics.Report {
	rep := report(nil)
	// A realistic set of evidence entries exercises escaping and sorting.
	rep.Evidence = append(rep.Evidence,
		mechanics.Evidence{
			Source: "stellar.expert/directory",
			URL:    "https://api.stellar.expert/explorer/directory/" + rep.Asset.Issuer,
			Claim:  `listed as "AQUA Issuer" on aqua.network`,
		},
		mechanics.Evidence{
			Source: "stellar.toml",
			URL:    "https://aqua.network/.well-known/stellar.toml",
			Claim:  "issuer flags: auth_required=false\nauth_revocable=true\nauth_clawback_enabled=true",
		},
	)
	return rep
}
