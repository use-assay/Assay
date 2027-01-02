package horizondata

import "testing"

func TestAccountSignerWeights(t *testing.T) {
	thresholds := AccountThresholds{Low: 1, Med: 2, High: 3}
	for _, tc := range []struct {
		name          string
		account       *Account
		master, other int
		known         bool
	}{
		{"nil account", nil, 0, 0, false},
		{"signing state absent", &Account{}, 0, 0, false},
		{"master omitted", &Account{SigningKnown: true, Thresholds: thresholds}, 1, 0, true},
		{"disabled master", &Account{SigningKnown: true, AccountID: "holder", Thresholds: thresholds, Signers: []Signer{
			{Key: "holder", Type: "ed25519_public_key", Weight: 0},
			{Key: "other", Type: "ed25519_public_key", Weight: 2},
			{Key: "preauth", Type: "preauth_tx", Weight: 3},
		}}, 0, 5, true},
		{"master excluded from other signers", &Account{SigningKnown: true, AccountID: "holder", Thresholds: thresholds, Signers: []Signer{
			{Key: "holder", Type: "ed25519_public_key", Weight: 4},
		}}, 4, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, limits, known := tc.account.MasterKeyWeight()
			other, otherKnown := tc.account.OtherSignerWeight()
			if master != tc.master || known != tc.known || other != tc.other || otherKnown != tc.known {
				t.Errorf("master=(%d, %t), other=(%d, %t); want %d, %d, known=%t", master, known, other, otherKnown, tc.master, tc.other, tc.known)
			}
			if tc.known && limits != thresholds {
				t.Errorf("thresholds = %+v, want %+v", limits, thresholds)
			}
		})
	}
}
