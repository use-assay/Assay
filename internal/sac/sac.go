// Package sac derives the Stellar Asset Contract address of a classic asset.
//
// The registry keys every attestation on the asset's SAC address, and that
// address is network-scoped: the same CODE-ISSUER has a different contract on
// pubnet and on testnet. This package computes exactly what
// `stellar contract id asset --asset CODE:ISSUER --network NETWORK` prints, so
// the attester can derive it for the registry's network without shelling out.
//
// The derivation is the protocol's, not a convention:
//
//	contract_id = SHA-256( XDR HashIDPreimage {
//	    type:      ENVELOPE_TYPE_CONTRACT_ID,
//	    networkID: SHA-256(network passphrase),
//	    contractIDPreimage: { type: CONTRACT_ID_PREIMAGE_FROM_ASSET, fromAsset: Asset },
//	})
//
// rendered as a `C…` strkey. No I/O: the network is an argument.
package sac

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/use-assay/assay/internal/strkey"
)

// XDR discriminants, fixed by the protocol (Stellar-transaction.x,
// Stellar-ledger-entries.x, Stellar-types.x).
const (
	envelopeTypeContractID      = 8
	contractIDPreimageFromAsset = 1
	assetTypeNative             = 0
	assetTypeCreditAlphanum4    = 1
	assetTypeCreditAlphanum12   = 2
	publicKeyTypeEd25519        = 0
)

// ErrInvalidAsset reports an asset code or issuer that cannot be encoded.
var ErrInvalidAsset = errors.New("sac: invalid asset")

// Passphrase maps standard network names ("testnet", "pubnet", "public", "futurenet", "standalone")
// to their Stellar network passphrase. If network is not a recognized name, it is returned unchanged.
func Passphrase(network string) string {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "testnet":
		return "Test SDF Network ; September 2015"
	case "pubnet", "public":
		return "Public Global Stellar Network ; September 2015"
	case "futurenet":
		return "Test SDF Future Network ; October 2022"
	case "standalone":
		return "Standalone Network ; February 2017"
	default:
		return network
	}
}

// Native returns the SAC address of the network's native asset (XLM).
func Native(networkPassphrase string) string {
	asset := make([]byte, 4)
	binary.BigEndian.PutUint32(asset, assetTypeNative)
	return contractAddress(networkPassphrase, asset)
}

// Address returns the SAC address of the classic asset code/issuer on the
// network identified by networkPassphrase.
func Address(code, issuer, networkPassphrase string) (string, error) {
	asset, err := encodeAsset(code, issuer)
	if err != nil {
		return "", err
	}
	return contractAddress(networkPassphrase, asset), nil
}

func contractAddress(networkPassphrase string, assetXDR []byte) string {
	networkID := sha256.Sum256([]byte(networkPassphrase))

	preimage := make([]byte, 0, 4+32+4+len(assetXDR))
	preimage = binary.BigEndian.AppendUint32(preimage, envelopeTypeContractID)
	preimage = append(preimage, networkID[:]...)
	preimage = binary.BigEndian.AppendUint32(preimage, contractIDPreimageFromAsset)
	preimage = append(preimage, assetXDR...)

	id := sha256.Sum256(preimage)
	return strkey.Encode(strkey.VersionContract, id[:])
}

// encodeAsset renders the XDR Asset union for a credit asset.
func encodeAsset(code, issuer string) ([]byte, error) {
	if code == "" || len(code) > 12 {
		return nil, fmt.Errorf("%w: code %q must be 1-12 characters", ErrInvalidAsset, code)
	}
	for _, r := range code {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return nil, fmt.Errorf("%w: code %q must be alphanumeric", ErrInvalidAsset, code)
		}
	}
	key, err := strkey.DecodeAccount(issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: issuer %q: %w", ErrInvalidAsset, issuer, err)
	}

	assetType, width := uint32(assetTypeCreditAlphanum4), 4
	if len(code) > 4 {
		assetType, width = assetTypeCreditAlphanum12, 12
	}
	out := binary.BigEndian.AppendUint32(nil, assetType)
	padded := make([]byte, width)
	copy(padded, code)
	out = append(out, padded...)
	out = binary.BigEndian.AppendUint32(out, publicKeyTypeEd25519)
	out = append(out, key...)
	return out, nil
}

// IsContractAddress reports whether s is a well-formed contract strkey (C…).
func IsContractAddress(s string) bool {
	_, err := strkey.DecodeContract(s)
	return err == nil
}

// ContractIDBytes decodes a contract strkey (C…) to its 32-byte contract ID,
// the value an XDR ScAddress of type CONTRACT carries. It rejects any strkey
// that is not a well-formed contract address, including G… accounts.
func ContractIDBytes(s string) ([]byte, error) {
	id, err := strkey.DecodeContract(s)
	if err != nil {
		return nil, fmt.Errorf("contract address %q: %w", s, err)
	}
	return id, nil
}
