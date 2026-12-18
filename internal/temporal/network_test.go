package temporal_test

import (
	"errors"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/temporal"
)

func networkObs(n horizon.Network, day int, bits mechanics.Mechanic) temporal.Observation {
	return temporal.Observation{
		Asset:     mechanics.Asset{Code: "USDC", Issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"},
		Network:   n,
		At:        time.Date(2026, 9, day, 0, 0, 0, 0, time.UTC),
		Mechanics: bits,
	}
}

// Two observations of the same CODE-ISSUER on different networks describe two
// different assets (#41). Between refuses the pair with a typed error and the
// unknown state, and reports no difference — a clawback bit that exists only
// on testnet must not read as "added" on pubnet.
func TestBetweenRefusesCrossNetworkPair(t *testing.T) {
	pub := networkObs(horizon.PublicNet, 1, 0)
	test := networkObs(horizon.TestNet, 2, mechanics.MechClawbackEnabled)

	tr, err := temporal.Between(pub, test)
	if !errors.Is(err, temporal.ErrCrossNetwork) {
		t.Fatalf("Between error = %v, want ErrCrossNetwork", err)
	}
	var typed *temporal.CrossNetworkError
	if !errors.As(err, &typed) || typed.From != horizon.PublicNet || typed.To != horizon.TestNet {
		t.Fatalf("error = %#v, want a *CrossNetworkError naming both networks", err)
	}
	if tr.State != temporal.Unknown {
		t.Fatalf("State = %s, want unknown", tr.State)
	}
	if tr.Added != 0 || tr.Removed != 0 || len(tr.AddedNames) != 0 {
		t.Fatalf("a refused pair reported a difference: added %v removed %v", tr.AddedNames, tr.RemovedNames)
	}
	if tr.Network != "" {
		t.Fatalf("a cross-network transition claims network %q", tr.Network)
	}
	if tr.Reason == "" {
		t.Fatal("a refused pair carries no reason")
	}

	// The one-axis helpers see the same refusal: nothing "added" either.
	if got := temporal.Added(pub, test); got.Bits != 0 {
		t.Fatalf("Added across networks = %v, want nothing", got.Names)
	}
	if got := temporal.Of([]temporal.Observation{pub, test}); got.State != temporal.Unknown {
		t.Fatalf("Of across networks: State = %s, want unknown", got.State)
	}
}

// A same-network pair is compared as always and names its network.
func TestBetweenSameNetworkNamesIt(t *testing.T) {
	a := networkObs(horizon.TestNet, 1, 0)
	b := networkObs(horizon.TestNet, 2, mechanics.MechClawbackEnabled)
	tr, err := temporal.Between(a, b)
	if err != nil {
		t.Fatalf("Between: %v", err)
	}
	if tr.State != temporal.Valid || tr.Network != horizon.TestNet {
		t.Fatalf("State %s network %q, want valid on testnet", tr.State, tr.Network)
	}
	if tr.Added != mechanics.MechClawbackEnabled {
		t.Fatalf("Added = %v, want clawback", tr.AddedNames)
	}
}

// An observation that declares no network predates network scoping. It is
// not treated as a different network, so saved reports from before the field
// existed still compare.
func TestBetweenUndeclaredNetworkStillCompares(t *testing.T) {
	old := networkObs("", 1, 0)
	now := networkObs(horizon.PublicNet, 2, 0)
	tr, err := temporal.Between(old, now)
	if err != nil || tr.State != temporal.Valid {
		t.Fatalf("Between(undeclared, pubnet) = %s, %v; want valid, nil", tr.State, err)
	}
}
