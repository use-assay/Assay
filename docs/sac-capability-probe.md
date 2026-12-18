# Which capability bits can a contract verify on chain? (#629)

The registry stores an attestation: a severity and a `mechanics` bitset that
an off-chain scanner computed and an attester signed. A consumer contract that
gates on it trusts that the bits were right when attested and are still right
now. This research asks how much of that trust a contract could replace by
asking the chain directly, through the asset's Stellar Asset Contract (SAC),
at the moment it gates.

**Answer: two of the six `MECH_*` bits, under conditions, and not the one that
matters most.** `AUTH_REQUIRED` can be read live. `CLAWBACK_ENABLED` can be
read live when authorization is not required, at the cost of one ledger write.
`AUTH_REVOCABLE` (freeze), `FLAGS_LOCKED`, `DOMAIN_UNVERIFIED` and
`BLOCKLISTED` cannot be read by a contract at all. A prototype probe, its
tests and its measured cost are in
[`assay-contracts/scratch/capability-probe`](../assay-contracts/scratch/capability-probe).
The recommendation is at the end: **do not adopt it into the registry or the
gate; keep it as a documented, tested research prototype**, and revisit if the
SAC ever exposes the issuer's flags.

All evidence is from **soroban-env-host 29.0.1**, the host the workspace's
`soroban-sdk = "29.0.1"` runs against. Paths are under
`src/builtin_contracts/stellar_asset_contract/`; line numbers are that
release's. Each claim is also pinned by a test in the prototype, so a host
upgrade that changes the behaviour turns a test red rather than silently
changing an answer.

## What a contract can call

The SAC's interface (`contract.rs`) has three kinds of function:

- **Reads with no authorization:** `balance` (line 186), `authorized`
  (line 196), `admin` (line 371), `decimals`, `name`, `symbol`, `allowance`.
- **Holder operations:** `transfer`, `approve`, `burn`. They need the
  holder's authorization, which a contract has for its own address.
- **Admin operations:** `mint` (line 337), `set_admin` (line 356),
  `set_authorized` (line 317), `clawback` (line 297). Each calls
  `admin.require_auth()` (lines 343, 359, 324, 304). A probe never has the
  admin's authorization, so it can learn something from an admin operation
  only if the operation checks a flag *before* it asks for authorization.

No function returns the issuer account's flags. Everything below is inferred
from how the functions above behave.

## Per-bit table

| Bit | Verifiable on chain? | How | Evidence (soroban-env-host 29.0.1) | Prototype test |
| --- | --- | --- | --- | --- |
| `MECH_AUTH_REQUIRED` (1<<0) | **Yes, live** | `authorized(fresh)` on a contract address with no balance entry returns `!AUTH_REQUIRED`, read from the issuer account at call time | `balance.rs` `is_authorized`, line 233: for `ScAddress::Contract` with no `Balance` entry, `Ok(!is_asset_auth_required(e)?)` (line 244); `is_asset_auth_required` (line 917) reads the issuer's `AUTH_REQUIRED` flag | `auth_required_is_read_live_and_leaves_clawback_unknown`, `every_probe_reads_the_issuer_now_not_a_snapshot` |
| `MECH_AUTH_REVOCABLE` (1<<1) | **No** | The only reader is `set_authorized`, which requires the admin's authorization before it checks the flag | `contract.rs` `set_authorized`: `admin.require_auth()` at line 324, then `write_authorization`, which checks `is_asset_auth_revocable` at `balance.rs` line 262. A probe fails at line 324 whatever the flag | `revocable_and_immutable_are_invisible_to_the_probe` |
| `MECH_CLAWBACK_ENABLED` (1<<2) | **Yes, live, only when `AUTH_REQUIRED` is clear; costs one write** | Zero `transfer` from the probe to a fresh address creates a balance entry whose `clawback` field is the issuer's flag now; zero `clawback` on it then fails with `BalanceError` if not clawbackable, or gets past that check to the admin's authorization if clawbackable | `balance.rs` `receive_balance`, line 100: a new contract balance is written with `clawback: is_asset_clawback_enabled(e)?` (line 131), after `is_authorized` (line 101), which refuses a fresh address when `AUTH_REQUIRED` is set. A zero spend from a contract with no entry succeeds (`spend_balance_no_authorization_check`, line 200 only refuses `amount > 0`). `contract.rs` `clawback`: `check_clawbackable` at line 300 *before* `admin.require_auth()` at line 304; `check_clawbackable` (`balance.rs` line 301) returns `BalanceError` "balance isn't clawbackable" (line 349) | `clawback_enabled_is_read_live`, `an_issuer_with_no_flags_is_verified_clear_on_both_probeable_bits` |
| `MECH_FLAGS_LOCKED` (1<<3, `AUTH_IMMUTABLE`) | **No** | The SAC never reads `AUTH_IMMUTABLE` | No reference to the immutable flag anywhere in `stellar_asset_contract/`; only `RequiredFlag`, `RevocableFlag` and `ClawbackEnabledFlag` are read (`balance.rs` lines 917–927) | `revocable_and_immutable_are_invisible_to_the_probe` |
| `MECH_DOMAIN_UNVERIFIED` (1<<4) | **No** | Off-chain: the issuer's `stellar.toml` and its reciprocal listing | No ledger entry holds a home domain's TOML; a contract cannot fetch | — |
| `MECH_BLOCKLISTED` (1<<5) | **No** | Off-chain: a curated list (StellarExpert) | Not on chain | — |

The scanner also has three holder-scoped bits that the contract ABI does not
carry. For completeness: `MECH_TRUSTLINE_CLAWBACK_ENABLED` for a given holder
is readable the same way (a zero `clawback(holder)` checks the trustline's
flag, `balance.rs` line 312, before authorization). `MECH_TRUSTLINE_DEAUTHORIZED`
is partly readable: `authorized(holder)` is false for both a deauthorized
trustline and one authorized only to maintain liabilities (`balance.rs`
line 841 tests `AuthorizedFlag` alone), so the two cannot be told apart. These
were not prototyped, because the registry gates on the issuer-level bits.

`admin()` is readable (line 371), so a contract can also check whether the SAC
admin is still the issuer — the fact behind the scanner's SAC-admin check. That
is not a `MECH_*` bit and is out of this question's scope.

## The prototype

`assay-capability-probe` has two entrypoints:

- `probe(sac) -> Capabilities { verified, set }`: the bits it established in
  this call, and which of those are set. A bit outside `verified` is unknown,
  not clear. `PROBEABLE_MASK` is `AUTH_REQUIRED | CLAWBACK_ENABLED`.
- `stale_bits(sac, attested) -> u32`: the verified bits whose live value
  differs from an attestation's `mechanics`.

Design decisions, each from a failure mode:

- **A fresh address per probe.** The issuer controls the SAC admin and can
  create or flip a balance entry on *any* contract address with
  `set_authorized` (`balance.rs` lines 270–289 write an entry even where none
  existed). A probe that asked about its own address could be answered by the
  issuer in advance: one `set_authorized(probe, true)` on an asset with
  `AUTH_REQUIRED` would make the probe read "not required" for ever after. The
  probe instead asks about the address a contract it deployed with a random
  salt would have (`deployer().with_current_contract(salt).deployed_address()`;
  nothing is deployed). `an_issuer_cannot_answer_for_the_probe_by_preparing_its_address`
  pins this. The salt comes from `env.prng()`, which the SDK documents as
  unsuitable for security-sensitive work: it resists an issuer preparing
  addresses ahead of time, not a validator choosing the seed.
- **Failure is "unknown", never "clear".** A call that fails — not a SAC, a
  missing issuer, an unexpected error — leaves the bit out of `verified`.
  `an_address_that_is_not_a_sac_verifies_nothing` pins it.
- **The clawback signal depends on error reporting.** A failed
  `require_auth` inside the SAC reaches the calling contract as
  `Error(Context, InvalidAction)`, because the host masks a callee's
  non-contract errors. The probe accepts exactly that (or an `Auth` error) as
  "got past the clawback check", and `BalanceError` (contract error 10,
  `builtin_contracts/contract_error.rs` line 24) as "not clawbackable".
  Anything else is unknown, so a host that changes this reporting makes the
  probe less informative, not wrong. This is the most fragile part of the
  design: it reads a capability from *how a call fails*.

## Cost

Measured with `env.cost_estimate()` in the prototype's
`probe_costs_are_within_the_recorded_baseline`, recorded in
[`cost-baseline.json`](../assay-contracts/scratch/capability-probe/cost-baseline.json)
with the registry's 10% tolerance, next to the registry's own
[`cost-baseline.json`](../assay-contracts/contracts/safety-registry/cost-baseline.json):

| Call | Instructions | Memory bytes | Read bytes | Write bytes |
| --- | ---: | ---: | ---: | ---: |
| registry `is_safe` | 22,869 | 3,284 | 0 | 0 |
| registry `get_safety` | 28,228 | 3,796 | 0 | 0 |
| probe, `AUTH_REQUIRED` set (one read) | 81,363 | 13,023 | 92 | 0 |
| probe, full (read, zero transfer, zero clawback) | 228,411 | 33,838 | 92 | 224 |

The full probe costs about ten times an `is_safe` check. More important than
the instructions is the **write**: every full probe creates a persistent SAC
balance entry at a fresh address, which the transaction pays rent for and which
stays in ledger state. A gate that probed on every deposit would leave one
dead entry per deposit. Reading only `AUTH_REQUIRED` avoids the write.

## Recommendation

**Do not adopt the probe into the registry or `assay-gate`. Keep it as a
research prototype; revisit if the SAC exposes the issuer's flags.**

1. **It cannot see the freeze capability.** `AUTH_REVOCABLE` is the bit a
   holder most needs to know about, and the one the registry's freeze-inclusive policy mask
   (`POLICY_MASK_FREEZE_INCLUSIVE`, `AUTH_REVOCABLE | CLAWBACK_ENABLED`) gates
   on. A probe that reports
   `AUTH_REQUIRED` and `CLAWBACK_ENABLED` clear says nothing about whether the
   issuer can freeze the holder. Presented as verification, it would invite
   exactly the misreading Assay exists to prevent. It cannot replace the
   attestation, and it cannot even make a "safe" answer more trustworthy.
2. **What it can add is one-sided.** `stale_bits` can catch an attestation
   gone stale on two bits: an issuer that enabled clawback after a clear
   attestation. The attestation lifecycle already addresses that case
   off chain: the attester's issuer watcher reports every authorization-flag
   change on an attested issuer as it lands ([attester.md](attester.md#issuer-watcher)),
   so the attestation can be renewed, and a consumer gates on `attested_at`
   freshness. The probe would add an on-chain check for two of the bits, at
   ten times the cost of the check it accompanies.
3. **The clawback read is a side-channel.** It infers a flag from the order of
   checks inside `clawback` and from how the host reports a callee's failure.
   Neither is an interface the SAC promises, and either could change in a host
   release. The tests would catch a change, but a production gate should not
   depend on the order in which a built-in contract checks its arguments.
4. **It writes ledger state to read a flag.** One persistent entry per full
   probe is a cost no read-only check should carry.

**When to revisit.** If a future protocol adds a SAC read that returns the
issuer's flags (or `AUTH_REVOCABLE` specifically), the picture changes:
`AUTH_REQUIRED`, `AUTH_REVOCABLE` and `CLAWBACK_ENABLED` — the whole
`CAPABILITY_MASK` — would become verifiable live, read-only and cheap. A gate
could then refuse whenever the live capability bits disagree with the
attestation, independent of the attester. The prototype's tests are the
regression suite to run against such a host.

## Reproducing

```sh
cd assay-contracts
cargo test --manifest-path scratch/capability-probe/Cargo.toml
UPDATE_COST_BASELINE=1 cargo test --manifest-path scratch/capability-probe/Cargo.toml   # re-record the cost
```

Like `scratch/quorum-budget`, the crate is excluded from the contracts
workspace and keeps its own `Cargo.lock`, so it adds nothing to the workspace
dependency graph. `make contract-test`, `make contract-lint` and CI do not run
it: run the commands above after a change to it or to the soroban-sdk version
it pins. It is not built by `build-contract`, not part of the wasm-size
baseline and not deployed.
