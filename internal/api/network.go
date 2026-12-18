package api

import (
	"net/http"
	"sort"
	"strings"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/scan"
)

// One server can answer more than one Stellar network (#632). The same
// CODE-ISSUER can exist on pubnet and testnet with different flags (#41), so
// every network-scoped request names its network, every answer states it, and
// nothing per-asset — history, the reputation cache, rate limits, metrics —
// is shared between networks.
//
// The request parameter is ?network=pubnet|testnet (horizon.ParseNetwork's
// vocabulary, so the full passphrase is accepted too). It defaults to pubnet
// when the server answers pubnet, which keeps every existing client's
// behaviour unchanged; a server configured for testnet alone defaults to
// testnet, because that is the only answer it can give. A network the server
// is not configured for is a 400, never a silent fallback to another ledger.

// networkParam is the query parameter naming the network a request is about.
const networkParam = "network"

// networkHeader states, on every network-scoped response, which network the
// answer is about — including error answers given after the network was
// resolved, so a client never has to infer it from the body.
const networkHeader = "X-Assay-Network"

// codeNetworkNotConfigured is the error code for a request naming a network
// this server does not answer, or naming no recognisable network at all.
const codeNetworkNotConfigured = "network_not_configured"

// NetworkName is the short name a response uses for a network passphrase:
// "pubnet" or "testnet". Any other passphrase is returned verbatim rather
// than mapped onto one of the two.
func NetworkName(n horizon.Network) string {
	switch n {
	case horizon.PublicNet:
		return "pubnet"
	case horizon.TestNet:
		return "testnet"
	default:
		return string(n)
	}
}

// networkScanner is one configured network and the scanner that reads it.
type networkScanner struct {
	network horizon.Network
	scanner *scan.Scanner
}

// scannerNetwork names the ledger a scanner reads. A scanner that cannot name
// one (an unrecognised Horizon host with no declared network) is filed under
// pubnet for routing only: every scan it runs still fails closed in
// resolveNetwork, so nothing it answers can be recorded under the wrong
// ledger.
func scannerNetwork(sc *scan.Scanner) horizon.Network {
	if sc == nil {
		return horizon.PublicNet
	}
	if n, err := sc.ResolveNetwork(); err == nil {
		return n
	}
	if sc.Network != "" {
		return sc.Network
	}
	return horizon.PublicNet
}

// scanners lists the networks this server answers, pubnet first, then testnet,
// then any other passphrase in sorted order, so every per-network listing
// (/readyz, /metrics) has a stable shape.
//
// Server.Networks is authoritative when set. Otherwise the single
// Server.Scanner answers the one network it reads, which is how every server
// built before #632 — and every test that sets Scanner — keeps working.
func (s *Server) scanners() []networkScanner {
	var out []networkScanner
	if len(s.Networks) > 0 {
		for n, sc := range s.Networks {
			if sc != nil {
				out = append(out, networkScanner{network: n, scanner: sc})
			}
		}
	} else if s.Scanner != nil {
		out = append(out, networkScanner{network: scannerNetwork(s.Scanner), scanner: s.Scanner})
	} else {
		// No scanner at all: a server built only to serve recorded history.
		// It answers pubnet, the default every server had before #632, and
		// has no scanner to run, exactly as before.
		out = append(out, networkScanner{network: horizon.PublicNet})
	}
	rank := func(n horizon.Network) int {
		switch n {
		case horizon.PublicNet:
			return 0
		case horizon.TestNet:
			return 1
		default:
			return 2
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := rank(out[i].network), rank(out[j].network)
		if ri != rj {
			return ri < rj
		}
		return out[i].network < out[j].network
	})
	return out
}

// defaultNetwork is the network a request that names none is about: pubnet
// when the server answers it, otherwise the first configured network.
func (s *Server) defaultNetwork() (networkScanner, bool) {
	all := s.scanners()
	if len(all) == 0 {
		return networkScanner{}, false
	}
	return all[0], true
}

// configuredNames is the human list of configured networks for an error
// message.
func (s *Server) configuredNames() string {
	var names []string
	for _, ns := range s.scanners() {
		names = append(names, NetworkName(ns.network))
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// lookupNetwork resolves a ?network= value against the configured set. An
// empty value is the default network. ok is false for an unparseable value
// and for a network this server does not answer.
func (s *Server) lookupNetwork(raw string) (networkScanner, bool) {
	if strings.TrimSpace(raw) == "" {
		return s.defaultNetwork()
	}
	want, err := horizon.ParseNetwork(raw)
	if err != nil {
		return networkScanner{}, false
	}
	for _, ns := range s.scanners() {
		if ns.network == want {
			return ns, true
		}
	}
	return networkScanner{}, false
}

// requestNetwork resolves the request's network and stamps it on the response.
// When the request names a network this server does not answer, it writes the
// 400 and returns ok false; the caller returns without writing anything else.
func (s *Server) requestNetwork(w http.ResponseWriter, r *http.Request) (networkScanner, bool) {
	raw := r.URL.Query().Get(networkParam)
	ns, ok := s.lookupNetwork(raw)
	if !ok {
		writeJSON(w, http.StatusBadRequest, apiErr(codeNetworkNotConfigured,
			"network "+quoteParam(raw)+" is not served here; configured: "+s.configuredNames()+
				". Use ?network=pubnet or ?network=testnet."))
		return networkScanner{}, false
	}
	w.Header().Set(networkHeader, NetworkName(ns.network))
	return ns, true
}

// networkKey is the network part of a per-client rate-limit key. It never
// fails: a request naming an unknown network is about to be refused with a
// 400 by its handler, and it is charged to the default network's bucket
// rather than given a fresh one per spelling, so varying the parameter cannot
// mint new buckets.
func (s *Server) networkKey(r *http.Request) string {
	if ns, ok := s.lookupNetwork(r.URL.Query().Get(networkParam)); ok {
		return NetworkName(ns.network)
	}
	if ns, ok := s.defaultNetwork(); ok {
		return NetworkName(ns.network)
	}
	return ""
}

// quoteParam renders a client-supplied parameter for an error message,
// bounded so a hostile value cannot inflate the response.
func quoteParam(v string) string {
	const max = 64
	if len(v) > max {
		v = v[:max] + "…"
	}
	return `"` + strings.ReplaceAll(v, `"`, `'`) + `"`
}
