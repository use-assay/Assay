# Indirect exposure: liquidity-pool shares and claimable balances

Assay's prospective answer ("what can the issuer do to a new holder?") and its
per-holder answer (`TrustlineCheck`, "what can the issuer do to this holder's
trustline?") both assume that the asset is held on a trustline. Two other ways
of holding an asset are not trustlines:

- **Liquidity-pool shares** (CAP-0038). A liquidity provider holds a
  pool-share trustline; the asset itself sits in the pool's reserves.
- **Claimable balances** (CAP-0023, with clawback from CAP-0035). A claimant
  holds a right to claim a balance that is in no one's trustline yet. The
  claimant may have no trustline for the asset at all.

This page records how far an issuer's freeze and clawback powers reach into
both. Each mechanism was demonstrated on testnet with an issuer we controlled,
and each statement below says whether it was demonstrated or comes from the
protocol text. It ends with what Assay could detect for a given holder and the
follow-up checks that would do it.

None of this changes severity. Severity is still derived from the issuer's
authorization flags, and these mechanisms are the reach of powers those flags
already report. It extends the paragraph "That clawback stops at trustlines"
in [the severity model](severity-model.md#what-severity-does-not-tell-you)
to pool shares, and adds freeze to it.

## Summary

| Holding | Freeze (`auth_revocable`) | Clawback (`auth_clawback_enabled`) |
| --- | --- | --- |
| Pool shares | **Reaches it.** Fully revoking the holder's trustline for a pool asset redeems the holder's shares in every pool that contains it into claimable balances. The frozen asset's balance cannot be claimed while the trustline is revoked. Downgrading to `authorized_to_maintain_liabilities` does **not** redeem. | **Not directly.** `Clawback` cannot touch pool shares or reserves. **Indirectly, yes:** after a full revocation the redeemed balance of the issuer's asset is clawback-enabled if the holder's trustline was, and `ClawbackClaimableBalance` takes it. |
| Claimable balance (as claimant) | **Reaches it.** Claiming needs an authorized trustline, so a revoked claimant cannot claim. | **Reaches it when the balance's own flag is set**, even if the claimant has no trustline. The flag is copied from the *creator's* trustline when the balance is created (or from the issuer's account flag, if the issuer created it). The claimant's own trustline flag does not matter until the balance is claimed. |

## Testnet demonstration

The run was made on 2026-12-18 against `https://horizon-testnet.stellar.org`
(protocol 30), ledgers 6318877–6318905. The testnet is reset periodically, after
which these hashes no longer resolve. The steps below are enough to repeat the
run on a fresh testnet.

| Role | Account |
| --- | --- |
| Issuer (`auth_revocable` + `auth_clawback_enabled`) | `GB6JB7DEPCUCBA4KOIRWWOINCWOBZBUQMXQQL52VVFL5I6US3WXKDCIL` |
| Holder (trustline and pool shares) | `GBMNSP2GRQJLZ3RTOWVN3VO5AKCMX3YYA443JSZ3W5VYFMHE5KH2IFOO` |
| Claimant | `GCWUIF5MY5PUISAVHEQP2HRVZ64UV57ZD6I3TLILOFAZSIUCRWCNL62M` |

The asset is `IXP-GB6JB7DEPCUCBA4KOIRWWOINCWOBZBUQMXQQL52VVFL5I6US3WXKDCIL`.
The pool is constant-product XLM/IXP, 30 bp, id
`86134ed025a0a12584a81dd22df89cd7b732526a73a68ae525d3e4ab856686f6`. Each
transaction is at `https://horizon-testnet.stellar.org/transactions/<hash>`.
Failed transactions are included in the ledger too, and the failures are part
of what is being demonstrated.

### Setup

| # | Ledger | Operation | Result | Hash |
| --- | --- | --- | --- | --- |
| 1 | 6318877 | issuer `SetOptions` sets `AUTH_REVOCABLE \| AUTH_CLAWBACK_ENABLED` | success | `d8a832d177dd6915759438224f1e7a9ca59f0394e71a34adb8e97f23aa2cf509` |
| 2 | 6318878 | holder `ChangeTrust` IXP (trustline gets `is_clawback_enabled: true`) | success | `a57505dd965a6573deab2c70e39f8b9ef2ea917392d15ade26ca2df5417de01d` |
| 3 | 6318879 | issuer pays holder 1000 IXP | success | `8676bc7b3467f8766db39e705ca6ad3b59c895c74976dc33a6c54fb76800b7a0` |
| 4 | 6318880 | holder `ChangeTrust` pool share + `LiquidityPoolDeposit` 100 XLM / 100 IXP | success | `5d62ac3a849a9491ec748a91e02bd1b091199ef9d54c8c376befc0ece0cd79a5` |

After step 4 the holder has 900 IXP on the trustline and 100 pool shares.

### A. Liquidity-pool shares

| # | Ledger | Operation | Result | Hash |
| --- | --- | --- | --- | --- |
| A1 | 6318881 | issuer `Clawback` 950 IXP from holder | **failed, `op_underfunded`** | `e63b39d037ae0eeb376d4a5051ae6e3edb07ccacbb008416cebc0709186a00d3` |
| A2 | 6318882 | issuer `Clawback` 900 IXP from holder | success; pool shares untouched | `3328d583a24805a808675269e3e21955602ef8462128692cc698b37688645081` |
| A3 | 6318883 | issuer `SetTrustLineFlags`: clear `authorized`, set `authorized_to_maintain_liabilities` | success; **pool shares still held, no claimable balance created** | `819fbcdabc1749c59645500f1d1749ab8eae8c151bbb14b9cb6348595d1d3cb2` |
| A4 | 6318884 | issuer `SetTrustLineFlags`: clear both | success; **pool-share trustline deleted, two claimable balances created** | `f772c3aaf0bc49f646916cce1d5360fc71e6843aea2624eafd2da423323fe528` |
| A5 | 6318885 | holder `ClaimClaimableBalance` on the IXP balance | **failed, `op_not_authorized`** | `e0aa55029dac781bd53467c36dc18918be4fcadbab776fcb4c27afcaaf50a470` |
| A6 | 6318886 | holder `ClaimClaimableBalance` on the XLM balance | success | `944134a7365a6a12b57133641fcdeb75ec860636c26fde28f2a8ad0a6a6bfb0d` |
| A7 | 6318887 | issuer `ClawbackClaimableBalance` on the IXP balance | success | `570ffe1a9422271d01b304e6bc8072fec63ddeebf5e436dbbcc0e63221ac6e8c` |

What A4 produced, as Horizon reports it:

- Effects: `trustline_flags_updated`, then for each pool asset a
  `claimable_balance_created` and a `claimable_balance_claimant_created`
  (unconditional predicate, claimant = holder), then
  `liquidity_pool_revoked`, two `claimable_balance_sponsorship_created`
  (sponsor = holder), and `liquidity_pool_removed`. The pool was removed because
  the holder was its only depositor. Horizon attributes the
  `claimable_balance_created` effects to the **issuer's** account, the
  operation's source, not to the holder.
- Balances:
  `000000007cd158b35a5881677cbeb88086f2cbfc1d1656a37cf78c5a8e896f9ac17d7b77`
  (100 XLM, `clawback_enabled: false`) and
  `00000000cf0de25e497643b7c04a2ec775bcfdcd7331d74c1c8394f21283e3dd81877dee`
  (100 IXP, `clawback_enabled: true`), both sponsored by the holder.

Findings:

1. **Clawback does not reach pool shares directly (demonstrated, A1–A2).**
   Clawback debits the trustline only; the 100 IXP in the pool were out of
   reach. CAP-0038 has no operation that claws back from a pool.
2. **A partial freeze does not reach pool shares (demonstrated, A3).**
   CAP-0038 redeems only when the trustline loses *both* `authorized` and
   `authorized_to_maintain_liabilities`. An issuer that only downgrades leaves
   the holder's shares in the pool.
3. **A full freeze forces redemption (demonstrated, A4).** The holder's shares
   in every pool containing the asset are withdrawn, the pool-share trustline is
   deleted, and each non-zero reserve leg becomes a claimable balance for the
   holder. Per CAP-0038 no balance is created for a leg whose claimant would be
   that leg's issuer (not demonstrated).
4. **The frozen leg stays frozen; the other leg does not (demonstrated,
   A5–A6).** The holder cannot claim the IXP balance while revoked, but can
   claim the XLM balance at once. A freeze converts the holder's position into
   a liquid other leg plus a frozen IXP balance. It does not freeze the whole
   position.
5. **Clawback reaches the redeemed leg (demonstrated, A7).** The redeemed IXP
   balance carried `clawback_enabled: true`, copied from the holder's IXP
   trustline. Per CAP-0038 the flag is set only when that trustline is
   clawback-enabled, so a holder whose trustline predates
   `auth_clawback_enabled` is not exposed this way either (not demonstrated).
   Freeze-then-clawback is a two-step path that takes the issuer's asset out
   of a pool position. Clawback alone cannot do it.
6. **Revocation can fail on reserves (protocol text, not demonstrated).**
   CAP-0038 adds `SET_TRUST_LINE_FLAGS_LOW_RESERVE` / `ALLOW_TRUST_LOW_RESERVE`
   for the case where the claimable balances cannot be sponsored.

### B. Claimable balances

| # | Ledger | Operation | Result | Hash |
| --- | --- | --- | --- | --- |
| B1 | 6318888 | issuer re-authorizes holder | success | `a4d787881f785592a6dd5cec2673239afdadc294e2ad6aab3bb86da1bd4f7f6a` |
| B2 | 6318889 | issuer pays holder 300 IXP | success | `b02dc951fadfa9e8f21957c0a0373b37382298666b6616ec33e757aeb5a5592b` |
| B3 | 6318890 | holder `CreateClaimableBalance` 100 IXP → claimant (claimant has **no** IXP trustline); balance `clawback_enabled: true` | success | `cb22e6ff041efa1ba8c185076ee78f2dca1f733e7d0bc9db3ce93fecf3e62dac` |
| B4 | 6318891 | issuer `ClawbackClaimableBalance` on it | success | `debf9aeaa56b8a0472689a042e3fde85c9a30e29b8016585aded28b1c65a73f4` |
| B5 | 6318892 | holder `CreateClaimableBalance` 50 IXP → claimant | success | `1779d250309212cf0365a01e3c0ee6167a702faf3d913af0fcb06261045a111a` |
| B6 | 6318893 | claimant `ChangeTrust` IXP | success | `8b37980a6a70fdbcf42ada684a4833474faa8e7cd8dedf18c0209b29544f9f9f` |
| B7 | 6318894 | issuer revokes claimant's trustline | success | `e8bfa21fe19e5542ff1fb1cf190010c852d8afa40ce37b25f10cc773de4dd3fe` |
| B8 | 6318895 | claimant `ClaimClaimableBalance` on the 50 IXP balance | **failed, `op_not_authorized`** | `b88e13d97d6ec40b0e4278a02f84f1cd138701b94c90f47b4308da132a2bb49a` |
| B9 | 6318897 | issuer `SetTrustLineFlags` clears `clawback_enabled` on the **holder's** trustline | success | `f339eaf1fbd89291d3cea1bf09a0cc0d1476539ade97e08344b3c32df972f60b` |
| B10 | 6318898 | holder `CreateClaimableBalance` 25 IXP → claimant; balance `clawback_enabled: false` | success | `d64a5d0b78a0be0266b25427ff988f9449db897ada5d9e2dceb5c3c89c4a69a3` |
| B11 | 6318899 | issuer `ClawbackClaimableBalance` on the 25 IXP balance | **failed, `op_not_clawback_enabled`** | `b7db882f7cf6fe93b9448037047745b31749ee0175a5624fbbc1d68a280a5bcc` |
| B12 | 6318900 | issuer `ClawbackClaimableBalance` on the 50 IXP balance (created before B9) | success | `66d8f0f18ff0d013f022de503972c041805e7ee472f85433f334af6cf06563d4` |
| B13 | 6318901 | issuer re-authorizes claimant | success | `7fa4c42b129542e26870a5f7af46989d8ef0dde1aa888456509d18bb1bb13ec7` |
| B14 | 6318902 | claimant claims the 25 IXP balance | success | `2518305b4ce9f9b8e5bb6d5fa33e0d8c427793b3285547ba71664410b96d5154` |
| B15 | 6318903 | issuer `Clawback` 25 IXP from the claimant's trustline | success | `322f5cc4462b471af682a0de8b10aa443196197ed174ef3707cb19744c19ef19` |
| B16 | 6318904 | issuer `CreateClaimableBalance` 10 IXP → claimant; balance `clawback_enabled: true` | success | `e72af13d51e8e94d556e7258b74a65ac55ba936c5b7f7459a9e4cb75b165f71a` |
| B17 | 6318905 | issuer `ClawbackClaimableBalance` on it | success | `4c2a7ec146d632ef0428e8ba85f2307850d5dfc49da47e88f42de255e3ad1a3d` |

Findings:

7. **A claimant with no trustline is still exposed to clawback (demonstrated,
   B3–B4).** `TrustlineCheck` on the claimant would report "does not hold this
   asset". That is true of the trustline, and it says nothing about the 100 IXP
   the issuer just reclaimed.
8. **Freeze blocks claiming (demonstrated, B7–B8).** Claiming credits the
   claimant's trustline, which must be authorized. By the same rule, an issuer
   with `auth_required` can withhold a claim by never authorizing the claimant
   (protocol behaviour, not demonstrated).
9. **The clawback flag belongs to the balance, fixed at creation from the
   creator (demonstrated, B9–B12, B16).** Clearing clawback on the creator's
   trustline stops it applying to balances created afterwards (B10–B11). It
   does not apply retroactively: the earlier balance stayed clawback-enabled
   (B12). An issuer-created balance takes the flag from the issuer's
   `auth_clawback_enabled` (B16). The claimant's trustline was
   clawback-enabled throughout and made no difference while the balance was
   unclaimed.
10. **Once claimed, the claimant's trustline flag governs (demonstrated,
    B14–B15).** The 25 IXP that could not be clawed back as a claimable balance
    could be clawed back from the claimant's trustline after the claim, because
    that trustline was clawback-enabled. A claim moves a balance from one
    clawback regime to the other.

### A Horizon detail that matters for any future parser

Horizon lists a pool-share balance in `/accounts/{id}` as
`asset_type: liquidity_pool_shares` with `is_authorized: false` and
`is_authorized_to_maintain_liabilities: false` (observed after step 4, while
the shares were perfectly usable). Pool-share trustlines have no flags under
CAP-0038, so these fields mean nothing. Read naively, they look like a frozen
trustline. Today `horizon.Client.Trustlines` skips any balance without an asset
code and issuer, which drops pool shares before anything reads those fields.
Code that starts reading pool shares has to filter on `asset_type` and must
never interpret those two booleans.

## What Assay could detect for a given holder

Everything needed is public on Horizon:

- **Pool shares.** `/accounts/{holder}` lists `liquidity_pool_shares` balances
  with a `liquidity_pool_id`. `/liquidity_pools/{id}` gives the reserves, and
  so whether the scanned asset is one of the two legs. For a pool containing
  the asset:
  - freeze reaches the position by forced redemption if the issuer has
    `auth_revocable`. It is a full revocation, and the other leg becomes
    claimable at once;
  - clawback reaches the redeemed leg if the holder's own trustline for the
    asset has `is_clawback_enabled`. The holder must hold that trustline to
    hold the pool shares, so this is the same flag `TrustlineCheck` already
    reads.
- **Claimable balances.** `/claimable_balances?claimant={holder}&asset={CODE}:{ISSUER}`
  lists the balances the holder can claim, each with
  `flags.clawback_enabled`. That flag answers clawback exactly, whatever the
  claimant's trustline says. Freeze reaches every such balance if the issuer
  has `auth_revocable` (the claim can be blocked) or `auth_required` (the
  claim needs authorization the issuer can withhold).
- **History.** A full revocation that redeemed pool shares has a
  `liquidity_pool_revoked` effect on the issuer's account, and a reclaimed
  balance has a `clawback_claimable_balance` operation. The attester already
  counts the latter as a use of clawback (`internal/attester/power.go`). The
  former is recorded only as the `set_trust_line_flags` freeze that caused it.

What Assay cannot know: who will become a claimant in future, or whether a
holder will later deposit into a pool. Those questions stay prospective, and
the issuer's flags already answer them.

## Follow-up checks

1. **Pool-share exposure in `TrustlineCheck`.** For a holder scan, list the
   holder's `liquidity_pool_shares` balances, resolve each pool's reserves, and
   for pools containing the asset add an informational finding: shares, pool
   id, "a full revocation redeems these into claimable balances" when the
   issuer has `auth_revocable`, and "the redeemed balance is clawback-enabled"
   when the holder's trustline is. No severity change, consistent with the
   existing trustline finding.
2. **Claimable-balance exposure in `TrustlineCheck`.** For a holder scan,
   query claimable balances by claimant and asset and report each with its
   `clawback_enabled` flag. This is the only way to give a correct per-holder
   answer to a claimant with no trustline, who today gets "does not hold this
   asset".
3. **Guard the Horizon parser against pool-share flags.** Add a
   `horizon.Client` test that an `/accounts` body with a
   `liquidity_pool_shares` entry (`is_authorized: false`) never produces a
   deauthorized trustline. Make the filter in `Trustlines` explicit on
   `asset_type`, rather than relying on the missing asset code.
4. **Extend `GET /api/v1/exposure`** to list pool-share and claimable-balance
   positions alongside trustlines once (1) and (2) exist, since a portfolio
   view that omits them under-reports exposure.
5. **Name redemption in the attester's power history.** When a
   `set_trust_line_flags` freeze has a `liquidity_pool_revoked` effect, record
   that it redeemed pool shares, so the history says what the freeze did to
   liquidity providers.
6. **Glossary entry.** Once (1) or (2) ships, define "indirect holding" in
   [the glossary](glossary.md) so the per-holder answer names which kind of
   holding it covers.

## Sources

- [CAP-0035: Asset Clawback](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0035.md):
  `ClawbackClaimableBalanceOp`, `CLAIMABLE_BALANCE_CLAWBACK_ENABLED_FLAG` and
  how it is set at creation.
- [CAP-0038: Automated Market Makers](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0038.md):
  pool-share trustlines (no flags), redemption on revocation in
  `SetTrustLineFlagsOp` / `AllowTrustOp`, and the `LOW_RESERVE` result codes.
- [CAP-0023: Two-Part Payments with ClaimableBalanceEntry](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0023.md):
  claimable balances and claiming.
- The testnet transactions above.
