package api_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/api"
	"github.com/use-assay/assay/internal/mechanics"
)

type checksBody struct {
	Checks []struct {
		ID          string   `json:"id"`
		Description string   `json:"description"`
		Inputs      []string `json:"inputs"`
	} `json:"checks"`
}

func getChecks(t *testing.T, srv *api.Server) checksBody {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/checks", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/checks = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var body checksBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v\n%s", err, rec.Body.String())
	}
	return body
}

// TestChecksEndpointMatchesTheScannerCheckTable fails when GET /api/v1/checks
// and the check table the server's scanner runs disagree (#761): every check
// is listed once, in ID order, with the scanner's own ID, description and
// declared inputs.
func TestChecksEndpointMatchesTheScannerCheckTable(t *testing.T) {
	srv := api.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	body := getChecks(t, srv)

	want := append([]mechanics.Check(nil), srv.Scanner.Engine.Checks...)
	sort.Slice(want, func(i, j int) bool { return want[i].ID() < want[j].ID() })
	if len(body.Checks) != len(want) {
		t.Fatalf("listed %d checks, the scanner runs %d", len(body.Checks), len(want))
	}
	seen := map[string]bool{}
	for i, got := range body.Checks {
		if seen[got.ID] {
			t.Fatalf("check %q listed twice", got.ID)
		}
		seen[got.ID] = true
		c := want[i]
		if got.ID != c.ID() || got.Description != c.Describe() || !reflect.DeepEqual(got.Inputs, c.Inputs()) {
			t.Errorf("entry %d = %+v, want id %q, description %q, inputs %v", i, got, c.ID(), c.Describe(), c.Inputs())
		}
	}

	// The order is the one reports and preimages bind (Engine.CheckIDs).
	ids := make([]string, len(body.Checks))
	for i, c := range body.Checks {
		ids[i] = c.ID
	}
	if !reflect.DeepEqual(ids, srv.Scanner.Engine.CheckIDs()) {
		t.Fatalf("ids = %v, want Engine.CheckIDs() %v", ids, srv.Scanner.Engine.CheckIDs())
	}
}

type stubCheck struct{ id string }

func (c stubCheck) ID() string       { return c.id }
func (c stubCheck) Describe() string { return "stub " + c.id }
func (c stubCheck) Inputs() []string { return []string{"Stat"} }
func (c stubCheck) Run(context.Context, *mechanics.Subject) (mechanics.Finding, error) {
	return mechanics.Finding{}, nil
}

// The list is read from the scanner at request time, not copied from a fixed
// table: a scanner running different checks is answered with those checks.
func TestChecksEndpointFollowsTheConfiguredEngine(t *testing.T) {
	srv := api.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.Scanner.Engine = &mechanics.Engine{Checks: []mechanics.Check{stubCheck{"zeta"}, stubCheck{"alpha"}}}

	body := getChecks(t, srv)
	if len(body.Checks) != 2 || body.Checks[0].ID != "alpha" || body.Checks[1].ID != "zeta" {
		t.Fatalf("checks = %+v, want alpha then zeta", body.Checks)
	}
	if body.Checks[0].Description != "stub alpha" {
		t.Fatalf("description = %q, want the check's Describe()", body.Checks[0].Description)
	}
}
