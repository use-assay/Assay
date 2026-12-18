package history

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/temporal"
)

const benchIssuer = "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"

// BenchmarkAppend measures the cost of one file-backed Append as the retained
// history grows. The store is seeded directly so setup does not pay the
// quadratic cost of appending every record through persistLocked.
func BenchmarkAppend(b *testing.B) {
	for _, records := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprintf("records=%d", records), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "history.jsonl")
			s, err := OpenWithLimits(path, records, 1)
			if err != nil {
				b.Fatalf("OpenWithLimits: %v", err)
			}
			asset := mechanics.Asset{Code: "AQUA", Issuer: benchIssuer}
			base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			list := make([]temporal.Observation, records)
			for i := range list {
				list[i] = temporal.Observation{
					Network:  horizon.PublicNet,
					Asset:    asset,
					At:       base.Add(time.Duration(i) * time.Second),
					Severity: mechanics.Clear,
				}
			}
			s.mu.Lock()
			s.byAsset[seriesKey{network: horizon.PublicNet, asset: asset.String()}] = list
			if err := s.persistLocked(); err != nil {
				s.mu.Unlock()
				b.Fatalf("seed persistLocked: %v", err)
			}
			s.mu.Unlock()

			b.ResetTimer()
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				o := temporal.Observation{
					Network:  horizon.PublicNet,
					Asset:    asset,
					At:       base.Add(time.Duration(records+i) * time.Second),
					Severity: mechanics.Clear,
				}
				if err := s.Append(o); err != nil {
					b.Fatalf("Append: %v", err)
				}
			}
			b.StopTimer()
			if err := s.Close(); err != nil {
				b.Fatalf("Close: %v", err)
			}
		})
	}
}
