package scan

import (
	"errors"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
)

func TestRPCURL(t *testing.T) {
	const override = "https://rpc.example.org"
	for _, tc := range []struct {
		name                string
		network             horizon.Network
		explicit, env, want string
	}{
		{"pubnet", horizon.PublicNet, "", "", DefaultPubnetRPC},
		{"testnet ignores blank env", horizon.TestNet, "", "  ", DefaultTestnetRPC},
		{"env overrides default", horizon.TestNet, "", " " + override + " ", override},
		{"explicit beats env", horizon.PublicNet, override, "https://other.example.org", override},
		{"private with env", "private", "", override, override},
		{"private without endpoint", "private", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ASSAY_RPC_URL", tc.env)
			s := Scanner{RPCURL: tc.explicit}
			got, err := s.rpcURL(tc.network)
			if tc.want == "" {
				if got != "" || !errors.Is(err, ErrRPC) || !strings.Contains(err.Error(), "ASSAY_RPC_URL") {
					t.Errorf("rpcURL = (%q, %v), want no URL and ErrRPC naming ASSAY_RPC_URL", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("rpcURL = (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}
