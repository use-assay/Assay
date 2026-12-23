package api

import (
	"net/http"
	"sort"

	"github.com/use-assay/assay/internal/mechanics"
)

// CheckInfo describes one check the scanner runs: the ID reports and
// preimages carry, what the check concludes (Check.Describe), and the Subject
// fields it reads (Check.Inputs), which name the sources it depends on.
type CheckInfo struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Inputs      []string `json:"inputs"`
}

// checksResponse is the body of GET /api/v1/checks.
type checksResponse struct {
	Checks []CheckInfo `json:"checks"`
}

// CheckCatalog lists eng's checks in ID order, the order Engine.CheckIDs
// gives and reports and preimages bind. It is built from the engine itself,
// so a client rendering findings reads the descriptions the scanner uses
// rather than a copy of docs/checks.md that can drift (#761).
func CheckCatalog(eng *mechanics.Engine) []CheckInfo {
	if eng == nil {
		eng = mechanics.NewEngine()
	}
	out := make([]CheckInfo, 0, len(eng.Checks))
	for _, c := range eng.Checks {
		inputs := append([]string{}, c.Inputs()...)
		out = append(out, CheckInfo{ID: c.ID(), Description: c.Describe(), Inputs: inputs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// handleChecks answers GET /api/v1/checks from the default network's scanner.
// Every configured scanner is built with the same engine, so the default one
// speaks for the server.
func (s *Server) handleChecks(w http.ResponseWriter, _ *http.Request) {
	var eng *mechanics.Engine
	if ns, ok := s.defaultNetwork(); ok && ns.scanner != nil {
		eng = ns.scanner.Engine
	}
	writeJSON(w, http.StatusOK, checksResponse{Checks: CheckCatalog(eng)})
}
