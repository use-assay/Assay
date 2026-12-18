package history_test

import (
	"testing"

	"github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/mechanics"
)

func BenchmarkStoreAppend(b *testing.B) {
	s := history.New()
	o := obs("AQUA", aquaIssuer, at(1), mechanics.MechAuthRevocable)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		o.At = at(1 + i%28)
		if err := s.Append(o); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStoreList(b *testing.B) {
	s := history.New()
	for i := 0; i < 100; i++ {
		if err := s.Append(obs("AQUA", aquaIssuer, at(1+i%28), mechanics.MechAuthRevocable)); err != nil {
			b.Fatal(err)
		}
	}
	a := mechanics.Asset{Code: "AQUA", Issuer: aquaIssuer}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.List(a)
	}
}
