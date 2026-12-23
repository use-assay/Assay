BINARY := assay
PKG := ./...

# `make` with no target prints the target list; every target carries a `##`
# description that `make help` reads.
.DEFAULT_GOAL := help

# How long each target fuzzes under `make fuzz`. `make test` already exercises
# the committed seed corpus; this default is for manual exploration.
FUZZTIME ?= 5m

CONTRACTS := assay-contracts
WASM := $(CONTRACTS)/out/assay_safety_registry.wasm

# Deployment coordinates. CONTRACT_ID is the live testnet deployment recorded in
# docs/deployment.md; override it to point the attest/read targets elsewhere.
NETWORK ?= testnet
SOURCE ?= assay-attester
CONTRACT_ID ?= CBK4FBIHMDTXCUPE4E3ZDVSFJSCY5FJETTKNIQPN4LFJIKKIBLKIXQ73
STELLAR_CLI_VERSION := 30.1.0

.PHONY: help doctor all build build-release test soak test-notify test-changelog test-preimage test-reproducibility test-stellar-cli-version check-translations test-check-translations cover lint fmt vet run clean \
	offline-test e2e-standalone e2e-ui record-e2e-replay contract-fuzz \
	contract-test contract-lint contract-build wasm-size \
	build-contract deploy-testnet attest reattest test-reattest-corpus test-multisig-admin-plan read check-stellar-cli-version verify-gate verify-wasm test-gate test-merge-gate \
	coverage-baseline test-coverage-floor sbom \
	test-attest-run fuzz check-stellar refresh-fixture eval eval-record eval-compare types

help: ## List every target with a one-line description
	@awk 'BEGIN {FS = ":.*## "; print "Usage: make <target>\n\nTargets:"} /^[a-zA-Z0-9_.-]+:.*## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

doctor: ## Check the local toolchain against the versions this repo pins
	./scripts/doctor.sh

all: build ## Build the scanner (same as build)

build: ## Build the scanner into ./assay
	go build -o $(BINARY) ./cmd/assay

# build-release builds the scanner under the flags that make the binary
# reproducible from any directory on any machine:
#
#   -trimpath      removes absolute file system paths from the binary
#   -buildvcs=false removes the working tree's VCS state (a dirty checkout
#                  would otherwise stamp vcs.modified=true)
#   CGO_ENABLED=0  removes the host C toolchain as an input
#
# The Go toolchain is pinned by go.mod, so the two inputs left are the source
# and the flags. CI proves the property by building this target twice in
# different directories and comparing hashes; see CONTRIBUTING.md
# ("Reproducible scanner builds").
#
# Note: this does not stamp a version. A build from a checkout reports
# ScannerIdentity "devel"; tagged releases are built by
# .github/workflows/release.yml with `go install ...@<tag>`, which stamps the
# tag. That split is deliberate: reproducibility of the local build and
# version binding of a release are separate guarantees.
build-release: ## Build the scanner reproducibly (trimpath, no VCS stamp, CGO off)
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -o $(BINARY) ./cmd/assay

# The in-browser bundle verifier (cmd/assay-wasm, #631). verifier-wasm builds
# the module and copies the Go loader it was built with next to it; serve it
# with `assay serve -verifier-dir $(VERIFIER_DIR)`. The size check builds the
# module and compares its gzipped size with cmd/assay-wasm/size-baseline.json
# (record a deliberate change with UPDATE_WASM_SIZE_BASELINE=1). The
# conformance target runs the module under Node against the fixtures the
# native verifier is tested with.
VERIFIER_DIR ?= build/verifier
.PHONY: verifier-wasm verifier-wasm-size verifier-wasm-conformance

verifier-wasm: ## Build the in-browser bundle verifier into $(VERIFIER_DIR)
	mkdir -p $(VERIFIER_DIR)
	GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w' -o $(VERIFIER_DIR)/assay.wasm ./cmd/assay-wasm
	cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" $(VERIFIER_DIR)/wasm_exec.js

verifier-wasm-size: ## Check the verifier module's gzipped size against its baseline
	ASSAY_WASM_SIZE=1 go test -count=1 -run TestModuleSizeWithinBaseline -v ./cmd/assay-wasm/

verifier-wasm-conformance: verifier-wasm ## Run the wasm verifier under Node against the native fixtures
	node cmd/assay-wasm/conformance.mjs $(VERIFIER_DIR)/wasm_exec.js $(VERIFIER_DIR)/assay.wasm

test: ## Run the Go tests with -race and -shuffle=on
	go test -race -shuffle=on $(PKG)

# soak runs the API under mixed load and fails if it leaks (#618). Behind a
# build tag, so `test` does not include it. See docs/serving.md.
SOAK_DURATION ?= 60s
soak: ## Run the API soak test (SOAK_DURATION=60s)
	go test -tags soak ./internal/api/ -run Soak -v -timeout 0 -soak.duration=$(SOAK_DURATION)

# test-notify exercises scripts/notify-scheduled-failure.sh against a stubbed
# gh, covering open/update/comment/close and the "exactly one issue" rule. CI
# runs it alongside the merge-gate tests.
test-notify: ## Test the scheduled-failure notifier against a stubbed gh
	bash ./scripts/test-notify-scheduled-failure.sh
	bash ./scripts/test-notify-startup-failure.sh

# test-changelog exercises scripts/check-changelog.sh against a temporary
# repository, covering public surface changes with and without a CHANGELOG.md
# entry and the documented opt-out label.
test-changelog: ## Test the changelog gate against a temporary repository
	bash ./scripts/test-check-changelog.sh

# test-reproducibility exercises scripts/reproducibility.sh against a stubbed
# assay binary and fixture tables, covering the PASS/MISMATCH/ENCODING/
# INCONCLUSIVE outcomes, their exit-code precedence, and the refusal of a
# table without a valid Preimage column. It needs no network, so CI runs it
# even though the script it tests does.
test-reproducibility: ## Test the reproducibility script offline against fixtures
	bash ./scripts/test-reproducibility.sh

# test-attest-run exercises scripts/attest-run.sh (the run record `make attest`
# writes) against stubbed assay and stellar binaries. No network, no key.
test-attest-run: ## Verify the attestation runner
	bash ./scripts/test-attest-run.sh

# test-stellar-cli-version exercises the Makefile preflight with a stub CLI.
test-stellar-cli-version: ## Verify Stellar CLI version checks
	bash ./scripts/test-stellar-cli-version.sh

# check-translations lists translations under docs/i18n/ that have fallen behind
# their English source and fails when docs/i18n/README.md and a translation's
# note disagree. It reads git history, so it needs a full (non-shallow) clone.
check-translations: ## Report stale translations under docs/i18n/
	bash ./scripts/check-translations.sh

# test-check-translations exercises scripts/check-translations.sh against a
# throwaway git repository. No network.
test-check-translations: ## Test the stale-translation check
	bash ./scripts/test-check-translations.sh

# test-preimage runs the independent Python encoder (written from
# docs/contract-interface.md alone) against the Go encoder over every committed
# vector, every internal/mechanics/testdata subject, and the language-neutral
# conformance cases. CI runs this as its own job; a deliberate encoding change
# fails here until the specification and both implementations agree.
test-preimage: ## Cross-check the evidence preimage against the Python encoder
	go test ./internal/attest/ -run IndependentEncoder -v

# e2e-standalone joins the scanner and the contracts on a local quickstart
# network (issue #463): fixture-derived Params are submitted with the stellar
# CLI, then get_safety and the example gate are asserted. CI starts the network
# with stellar/quickstart; locally, run `stellar container start local` first.
# The script refuses a non-loopback RPC URL and never contacts a public network.
e2e-standalone: ## Run the scanner and contracts against a local quickstart network
	./scripts/e2e-standalone.sh

# cover prints the same per-package table CI puts in the job summary
# (scripts/coverage-report.sh), lowest coverage first. It reports; the floor
# CI enforces is checked by coverage-baseline below. The test exit status is
# preserved so a failing test still fails.
cover: ## Print the per-package coverage table, lowest first
	@go test -covermode=atomic -coverprofile=coverage.out $(PKG) > coverage.log 2>&1; \
	rc=$$?; cat coverage.log; echo; \
	./scripts/coverage-report.sh coverage.log coverage.out; \
	exit $$rc

# coverage-baseline runs the tests exactly as CI's Go job does and records
# per-package coverage in docs/coverage-baseline.txt, the floor CI holds every
# PR to (#779). Run it when a PR raises coverage (CI asks for it) or when a
# drop is deliberate, and commit the file.
coverage-baseline: ## Record per-package coverage as the CI floor (docs/coverage-baseline.txt)
	go test -race -shuffle=on -covermode=atomic -coverprofile=coverage.out $(PKG) > coverage.log 2>&1 || { cat coverage.log; exit 1; }
	./scripts/check-coverage.sh --write coverage.log docs/coverage-baseline.txt

test-coverage-floor: ## Test the coverage floor check against fixture logs
	bash ./scripts/test-check-coverage.sh

# sbom prints the CycloneDX SBOM the release workflow attaches, for a local
# build of the scanner (#782).
sbom: build ## Print the CycloneDX SBOM of a local ./assay build
	go run ./cmd/sbom ./$(BINARY)

# Runs each fuzz target for FUZZTIME. CI runs a short 20s per target; this
# target is for longer manual passes: make fuzz FUZZTIME=10m
fuzz: ## Discover and run every fuzz target for FUZZTIME each (default 5m)
	./scripts/fuzz.sh "$(FUZZTIME)" $(if $(FUZZ_FILTER),--filter "$(FUZZ_FILTER)",)

fmt: ## Format the Go source with gofmt
	gofmt -w .

vet: ## Run go vet over every package
	go vet $(PKG)

lint: ## Run golangci-lint
	golangci-lint run

run: build ## Build and start the API on :8080
	./$(BINARY) serve

contract-test: ## Run the contract tests with cargo test
	cd $(CONTRACTS) && cargo test

contract-lint: ## Check contract formatting and run clippy with warnings denied
	cd $(CONTRACTS) && cargo fmt --all -- --check
	cd $(CONTRACTS) && cargo clippy --all-targets -- -D warnings

# contract-build is the plain compile: every contract, no wasm optimizer,
# into $(CONTRACTS)/target/wasm32v1-none/release/. It goes through the stellar
# CLI because soroban-sdk 30 refuses a wasm build any other way: its build
# script requires STELLAR_CLI_VERSION >= 30 from `stellar contract build`, since
# the contract spec is only correct once the CLI has shaken it. A plain
# `cargo build --target wasm32v1-none` now fails by design.
contract-build: check-stellar-cli-version ## Compile the contracts to wasm without the stellar optimizer
	stellar contract build --manifest-path $(CONTRACTS)/Cargo.toml --optimize=false

# contract-fuzz replays the committed regression inputs, then runs the registry
# sequence fuzzer (#611) for CONTRACT_FUZZ_SECS. It needs a nightly toolchain
# and cargo-fuzz (see assay-contracts/fuzz/README.md). On macOS the sanitizer is
# off and the instrumented registry dylib resolves coverage symbols at load
# time, because Apple's linker otherwise refuses it.
CONTRACT_FUZZ_SECS ?= 60
ifeq ($(shell uname),Darwin)
CONTRACT_FUZZ_ENV := RUSTFLAGS="-Clink-arg=-undefined -Clink-arg=dynamic_lookup"
CONTRACT_FUZZ_FLAGS := --sanitizer none
endif
contract-fuzz: ## Replay fuzz regressions, then fuzz registry sequences for CONTRACT_FUZZ_SECS (default 60)
	cd $(CONTRACTS)/fuzz && cargo test
	cd $(CONTRACTS)/fuzz && $(CONTRACT_FUZZ_ENV) cargo +nightly fuzz run $(CONTRACT_FUZZ_FLAGS) registry_sequences -- -max_total_time=$(CONTRACT_FUZZ_SECS)

# e2e-ui runs the browser end-to-end tests (#612): it builds ./assay, starts
# `assay serve -replay` on the recording in internal/api/testdata/e2e/replay,
# and drives the UI in headless Chromium with Playwright, pinned with a
# lockfile in e2e/ui. Needs Node; after `npm ci` and the browser download it
# runs offline. See docs/testing.md ("Browser end-to-end tests").
e2e-ui: build ## Run the browser end-to-end tests against a replayed server
	cd e2e/ui && npm ci --no-audit --no-fund
	cd e2e/ui && npx playwright install chromium
	cd e2e/ui && ASSAY_BIN="$(CURDIR)/$(BINARY)" npx playwright test

# record-e2e-replay re-records that replay from the live network and checks it
# still reproduces every state the browser tests assert. Manual only.
record-e2e-replay: ## Re-record the e2e UI replay from the live network (manual)
	./scripts/record-e2e-replay.sh

wasm-size: ## Check the contract wasm sizes against assay-contracts/wasm-size-baseline.json
	./scripts/check-wasm-size.sh

# Fail before invoking a CLI version that may produce incompatible output or wasm.
check-stellar-cli-version: ## Check the pinned Stellar CLI version
	@actual="$$(stellar --version 2>/dev/null || true)"; \
	if ! printf '%s\n' "$$actual" | grep -Eq '(^|[^0-9])$(subst .,[.],$(STELLAR_CLI_VERSION))([^0-9]|$$)'; then \
		[ -n "$$actual" ] || actual='not installed'; \
		echo "error: expected stellar CLI $(STELLAR_CLI_VERSION), found '$$actual'." >&2; \
		echo "Install stellar CLI $(STELLAR_CLI_VERSION) and retry." >&2; \
		exit 1; \
	fi

# build-contract produces the deployable artifact. It goes through the stellar
# CLI because the CLI also runs the wasm optimizer and checks the exported
# interface; contract-build above is the same build without the optimizer.
build-contract: check-stellar-cli-version ## Build the attestation contract
	stellar contract build --manifest-path $(CONTRACTS)/Cargo.toml \
		--package assay-safety-registry --out-dir $(CONTRACTS)/out

# verify-wasm rebuilds each contract from the committed source and checks the
# result against the wasm hashes recorded in docs/deployment.md. It builds into
# a temporary directory, so it never disturbs the artifact deploy-testnet would
# upload, and it never edits the document or submits a transaction.
#
# It exits 0 only when every recorded hash is reproduced. Until
# assay-contracts/rust-toolchain.toml exists (#127) the toolchain is whatever
# rustup has installed, which does not determine the bytes, so the run reports
# UNVERIFIABLE and exits 2. That is the honest answer, not a failure of the
# source. See docs/deployment.md ("Does the source still build what is
# deployed?").
verify-wasm: ## Verify the attestation contract artifact
	./scripts/verify-wasm-source.sh $(if $(SOURCE_REF),--source-ref "$(SOURCE_REF)",)

deploy-testnet: build-contract ## Deploy the contract to testnet and print the new ID
	stellar contract deploy --wasm $(WASM) \
		--source-account $(SOURCE) --network $(NETWORK)
	@echo
	@echo "Deployed. Record the contract ID in docs/deployment.md, then run:"
	@echo "  stellar contract invoke --id <ID> --source-account $(SOURCE) \\"
	@echo "    --network $(NETWORK) -- init --admin \$$(stellar keys address $(SOURCE))"

# check-stellar guards the targets that shell out to the stellar CLI. Without
# it, a missing binary surfaces as a bare "command not found" mid-recipe, with
# no hint of what to install; this fails fast and points at the install docs
# instead (#457).
check-stellar: ## Check whether Stellar CLI is installed
	@command -v stellar >/dev/null 2>&1 || { \
		echo "error: the 'stellar' CLI was not found on your PATH. Install it from https://developers.stellar.org/docs/build/smart-contracts/getting-started/setup and re-run 'make attest'." >&2; \
		exit 1; \
	}

# attest scans ASSET live and writes the result on-chain.
#
# Every number submitted comes from `assay attestation`, which derives severity,
# the mechanic bitset, and evidence_hash from that scan. Nothing here lets a
# hand-written value reach the contract.
# attest writes one run record per invocation under attest-runs/ (see
# docs/attestation-writer.md, "The run record"), whatever the outcome.
attest: check-stellar-cli-version build ## Submit an attestation on-chain
	@ASSAY_BIN=./$(BINARY) NETWORK=$(NETWORK) CONTRACT_ID=$(CONTRACT_ID) SOURCE=$(SOURCE) \
		bash ./scripts/attest-run.sh --asset '$(ASSET)'

# reattest walks the attested corpus (scripts/attested-assets.txt) through
# `make attest`'s runner. It is a manual, key-holder-run procedure; see
# docs/reattestation.md. Undetermined scans are skipped, never attested.
reattest: check-stellar-cli-version build ## Refresh an on-chain attestation
	@ASSAY_BIN=./$(BINARY) NETWORK=$(NETWORK) CONTRACT_ID=$(CONTRACT_ID) SOURCE=$(SOURCE) \
		bash ./scripts/reattest-corpus.sh

test-reattest-corpus: ## Test the reattestation corpus
	bash ./scripts/test-reattest-corpus.sh

test-multisig-admin-plan: ## Test the multisig administrator plan
	bash ./scripts/test-multisig-admin-plan.sh

# read calls get_safety against the deployed contract. It simulates rather than
# submits, so reading an attestation costs nothing and needs no signature.
read: check-stellar-cli-version ## Read an attestation from the contract
	@test -n "$(ASSET)" || { echo 'usage: make read ASSET=CODE-ISSUER'; exit 2; }
	@set -eu; \
	sac=$$(stellar contract id asset --asset "$$(printf '%s' '$(ASSET)' | sed 's/-/:/')" --network $(NETWORK)); \
	echo "$(ASSET) -> $$sac"; \
	stellar contract invoke --id $(CONTRACT_ID) --source-account $(SOURCE) --network $(NETWORK) \
		--send=no -- get_safety --asset "$$sac"

# Runs the merge gate against a commit range, the same script CI runs on every
# PR. Verify a change offline before opening the PR:
#   make verify-gate BASE=main HEAD=HEAD
verify-gate: ## Run the merge gate over BASE..HEAD locally
	@test -n "$(BASE)" || { echo 'usage: make verify-gate BASE=<sha-or-ref> HEAD=<sha-or-ref>'; exit 2; }
	./scripts/merge-gate.sh "$(BASE)" "$(HEAD)"

test-gate: ## Test the merge-gate script and the automerge bot offline
	bash ./scripts/test-merge-gate.sh
	GITHUB_REPOSITORY=use-assay/Assay node .github/scripts/automerge.test.js

test-merge-gate: test-gate ## Same as test-gate

# Records the labelled corpus's classification, per subject and per check.
# Commit the result when the classifier's output is intended to change; it is
# the baseline eval-compare diffs against.
eval-record: ## Record the labelled corpus's classification as the eval baseline
	go run ./cmd/eval -out docs/eval-baseline.json

# Re-captures one corpus fixture from the URLs recorded in PROVENANCE.md and
# prints a diff, so a maintainer can judge whether a moved verdict reflects a
# real change or a regression. It needs network access, so it is deliberately
# not part of `make test` or CI. A fetch that fails writes nothing.
#
#   make refresh-fixture SUBJECT=aqua-clear-verified
#   make refresh-fixture SUBJECT=aqua-clear-verified DRY_RUN=1
refresh-fixture: ## Re-capture one corpus fixture and print its diff
	@test -n "$(SUBJECT)" || { echo 'usage: make refresh-fixture SUBJECT=<fixture-dir>'; exit 2; }
	go run ./cmd/refreshfixture -subject "$(SUBJECT)" $(if $(DRY_RUN),-dry-run,)

# Regenerates the TypeScript client types from openapi.yaml. The generator
# version is pinned in scripts/gen-types.sh; CI runs this target and fails when
# clients/ts/assay.d.ts differs from the committed file.
types: ## Regenerate the TypeScript client types from openapi.yaml
	./scripts/gen-types.sh

# Compares the current classifier against the recorded baseline and reports
# what moved: severity, mechanics and evidence separately, with undetermined
# subjects and corpus membership changes reported on their own. Exits 0 on a
# movement so it can be read as a report; add STRICT=1 to make movement fail.
eval-compare: ## Compare the classifier against the recorded eval baseline
	@go run ./cmd/eval -compare docs/eval-baseline.json $(if $(STRICT),-strict,)

# Prints the confusion matrix over the labelled corpus, showing agreements
# and disagreements per severity level and per check with undetermined as
# its own outcome class. Sample size is printed with every result.
# Precision and recall require -precision-recall and carry a sample-size
# caveat.
eval: ## Print the confusion matrix and precision/recall over the corpus
	@go run ./cmd/eval -confusion -precision-recall

clean: ## Remove build, coverage and contract output
	rm -f $(BINARY) coverage.out coverage.html coverage.log
	rm -rf $(CONTRACTS)/out
	cd $(CONTRACTS) && cargo clean
