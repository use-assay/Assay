package scan

import (
	"context"
	"errors"
	"fmt"

	"github.com/use-assay/assay/internal/differential"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/sac"
	"github.com/use-assay/assay/internal/sep1"
)

// This file answers the holder question for a Soroban contract (C…) holder
// (issue #619).
//
// Gates, vaults and AMMs built on Soroban hold classic assets as contracts.
// A contract cannot hold a trustline: its balance is an entry in the asset's
// Stellar Asset Contract storage, with its own authorized and clawback fields,
// set from the issuer's flags when the balance is created. So the lookup goes
// to Stellar RPC (getLedgerEntries) instead of Horizon, and the trustline
// check reasons over the entry with the same CAP-0035 branches.

// IsContractHolder reports whether holder names a contract (C…) rather than an
// account. A contract holder is read from its SAC balance entry, never from
// Horizon trustlines.
func IsContractHolder(holder string) bool {
	return sac.IsContractAddress(holder)
}

// contractHolderUserAgent identifies the RPC read, like the other clients.
var contractHolderUserAgent = "assay/" + horizon.Version + " (+https://github.com/use-assay/Assay)"

// fillContractHolder reads holder's balance entry in the asset's SAC and
// records it on sub. Every way the read can fail to produce an answer is
// recorded as HolderTrustlineErr with an attempt time, so the trustline
// check reports it as undetermined: an unreadable entry is never rendered as
// "no balance". Only an RPC that answered with no entry is "no balance".
func (s *Scanner) fillContractHolder(ctx context.Context, sub *mechanics.Subject, a mechanics.Asset, holder string) {
	sub.Holder = holder
	sub.HolderContract = true

	fail := func(err error) {
		sub.HolderTrustlineErr = sep1.CanonicalFailure(err)
		sub.HolderAttemptedAt = s.now()
	}

	network := sub.Network
	if network == "" {
		fail(errors.New("scan: no network to read the SAC balance on"))
		return
	}
	sacAddr := sub.SACAddress
	if sacAddr == "" {
		addr, err := sac.Address(a.Code, a.Issuer, string(network))
		if err != nil {
			fail(fmt.Errorf("scan: derive SAC address: %w", err))
			return
		}
		sacAddr = addr
	}
	sub.HolderSAC = sacAddr

	rpcURL, err := s.rpcURL(network)
	if err != nil {
		fail(err)
		return
	}
	sub.HolderSourceURL = rpcURL

	// Two sequential RPC calls, each bounded by the fetch timeout, as in
	// ResolveAsset.
	rpcCtx, cancel := context.WithTimeout(ctx, 2*s.fetchTimeout())
	defer cancel()

	// A SAC address and its storage are network-scoped. An endpoint serving
	// another network would answer "no entry" for a balance that exists, so
	// the endpoint's network is checked before its answer is believed.
	served, err := rpcNetwork(rpcCtx, s.rpcClient(), rpcURL)
	if err != nil {
		fail(err)
		return
	}
	if served != string(network) {
		fail(fmt.Errorf("%w: rpc at %s serves %q, but the scan is of %q", ErrRPC, rpcURL, served, network))
		return
	}

	client := &differential.Client{BaseURL: rpcURL, HTTP: s.rpcClient(), UserAgent: contractHolderUserAgent}
	bal, err := client.SACBalance(rpcCtx, sacAddr, holder)
	switch {
	case errors.Is(err, differential.ErrEntryAbsent):
		// The RPC answered: there is no balance entry. That is "not listed",
		// a completion, not an attempt.
		sub.HolderFetchedAt = s.now()
	case err != nil:
		fail(err)
	default:
		sub.HolderTrustline = &horizon.TrustlineBalance{
			AssetType:         assetType(a.Code),
			AssetCode:         a.Code,
			AssetIssuer:       a.Issuer,
			IsAuthorized:      bal.Authorized,
			IsClawbackEnabled: bal.Clawback,
			LatestLedger:      bal.LatestLedger,
		}
		sub.HolderFetchedAt = s.now()
		sub.HolderLedger = bal.LatestLedger
	}
}

// assetType is the Horizon asset_type for a classic asset code.
func assetType(code string) string {
	if len(code) <= 4 {
		return "credit_alphanum4"
	}
	return "credit_alphanum12"
}
