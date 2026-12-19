package api

import (
	"math"
	"sort"
)

// Holder is one address + balance pair the concentration analyzer sees.
// Balances are in asset-native units (stroops for native XLM). Callers
// are expected to filter out the issuer and any known burn/sink address
// before passing the slice in — this layer treats input as circulating.
type Holder struct {
	Address string
	Balance float64
}

// ConcentrationReport is the shape attached to the evidence block for
// issue #767. It is deliberately small and self-describing so the verdict
// layer can treat it as an independent signal.
type ConcentrationReport struct {
	Top1Share     float64 `json:"top1_share"`
	Top5Share     float64 `json:"top5_share"`
	Top10Share    float64 `json:"top10_share"`
	HHI           float64 `json:"hhi"`
	Score         float64 `json:"score"`
	HolderCount   int     `json:"holder_count"`
	TotalSupply   float64 `json:"total_supply"`
	UnevaluatedBy string  `json:"unevaluated_by,omitempty"`
}

// AnalyzeConcentration computes the concentration metrics. Pure function:
// no network, no clock, no randomness, so the verdict stays reproducible
// across runs and across the replay path from issue #608.
//
// Score rises with HHI and the top-1 share, both of which are already
// bounded in [0, 1]. The combination is scaled into [0, 100] and clamped.
func AnalyzeConcentration(holders []Holder) ConcentrationReport {
	if len(holders) == 0 {
		return ConcentrationReport{UnevaluatedBy: "no_holders"}
	}
	sorted := make([]Holder, len(holders))
	copy(sorted, holders)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Balance > sorted[j].Balance
	})

	var total float64
	for _, h := range sorted {
		if h.Balance > 0 {
			total += h.Balance
		}
	}
	if total == 0 {
		return ConcentrationReport{UnevaluatedBy: "zero_supply", HolderCount: len(sorted)}
	}

	top1 := sorted[0].Balance / total
	top5 := topNShare(sorted, 5, total)
	top10 := topNShare(sorted, 10, total)

	var hhi float64
	for _, h := range sorted {
		share := h.Balance / total
		hhi += share * share
	}

	// Combine HHI (already in [0,1]) with top-1 share. Weighting 60/40
	// matches how severity bands bucket in the existing verdict tables.
	raw := 0.6*hhi + 0.4*top1
	score := math.Min(100, math.Max(0, raw*100))

	return ConcentrationReport{
		Top1Share:   round4(top1),
		Top5Share:   round4(top5),
		Top10Share:  round4(top10),
		HHI:         round4(hhi),
		Score:       round2(score),
		HolderCount: len(sorted),
		TotalSupply: total,
	}
}

func topNShare(sorted []Holder, n int, total float64) float64 {
	if n > len(sorted) {
		n = len(sorted)
	}
	var sum float64
	for i := 0; i < n; i++ {
		if sorted[i].Balance > 0 {
			sum += sorted[i].Balance
		}
	}
	return sum / total
}

func round4(f float64) float64 { return math.Round(f*10000) / 10000 }
func round2(f float64) float64 { return math.Round(f*100) / 100 }

// DowngradeThreshold is the score above which the verdict layer treats
// concentration as a downgrade reason. Documented in
// docs/NOTES_608_767.md alongside the other verdict knobs.
const DowngradeThreshold = 65.0

// IsConcentrated reports whether the score crosses the downgrade band.
func (r ConcentrationReport) IsConcentrated() bool {
	return r.UnevaluatedBy == "" && r.Score >= DowngradeThreshold
}
