<!-- Template: parenthesis_milestone_schema.md -->
# Index

The milestones for the ChainTorrent MVP and its post-quantum cryptographic suite, spanning workspace foundation to clean-machine release on public-plaintext `Base` with Day-1 post-quantum readiness. Milestones and delivery groupings are addressed strictly by their architectural and dependency role and never by ordinal; each names the exact upstream milestone titles whose folders must be reported done by `orchestrate`'s walk before it enters `refine` or `frame` ([roles.md](../agents/process/roles.md)) and what it unblocks, so insertion and refinement leave every peer milestone valid.

- Executive Summary
- Pipeline Context
- Selection Criteria
- Shared Infrastructure
- Milestones, grouped by delivery role: foundation, shared products, and algebraic capabilities; upstream family-port packages; concrete and adapter implementation ring; orchestrator and core installer/daemon composition; onboarding shells, off-read-path services, and downstream calibration/E2E; acceptance and release
- Iteration Semantics
- Features Context
- Feasibility Insights
- Non-Functional Alignment
- Architecture Summary, Services, Components, Dependency Resolution, Component Details, Integration Requirements
- Migration Context

Sources: [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), and [MVP Execution Trace](../research/MVP%20Execution%20Trace.md).
Governed by [docs/agents/index.md](../agents/index.md) ([workplan-structure.md](../agents/standards/structure/workplan-structure.md), [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md), [composition.md](../agents/standards/code/composition.md), [dependency-injection.md](../agents/standards/code/dependency-injection.md), [types.md](../agents/standards/code/types.md), [guards.md](../agents/standards/code/guards.md), [errors-and-returns.md](../agents/standards/code/errors-and-returns.md), [debugging.md](../agents/process/proof/debugging.md), [instrumentation.md](../agents/standards/code/instrumentation.md), [linting-proof.md](../agents/process/proof/linting-proof.md), [terminal-policy.md](../agents/process/terminal-policy.md), [orchestration.md](../agents/process/orchestration.md), [roles.md](../agents/process/roles.md), [mocks.md](../agents/standards/testing/mocks.md), [tests.md](../agents/standards/testing/tests.md), [integration.md](../agents/standards/testing/scopes/integration.md), [e2e.md](../agents/standards/testing/scopes/e2e.md)).
Synthesizes the settled planning baseline: [business-case-revised.md](business-case-revised.md), [feature-spec.md](feature-spec.md), [technical-approach.md](technical-approach.md), [technical-feasibility.md](technical-feasibility.md), [non-functional-requirements.md](non-functional-requirements.md), [risk-register.md](risk-register.md), [success-metrics.md](success-metrics.md), [dependency-map.md](dependency-map.md) (and [dependency-map/README.md](dependency-map/README.md)), [product-requirements.md](product-requirements.md), [system-architecture.md](system-architecture.md), [tech-stack.md](tech-stack.md), [technical-requirements.md](technical-requirements.md), and [master-plan.md](master-plan.md).

# Executive Summary

The milestones, grouped by dependency role across the three-ring package graph ([dependency-map.md](dependency-map.md), [master-plan.md](master-plan.md)), carry the system from workspace bootstrap to verified clean-machine release on public-plaintext `Base` alongside the complete post-quantum cryptographic suite.
The **foundation, shared products, and algebraic capabilities** grouping establishes the Cargo + TypeScript workspace lint/doc-check/CI gates, early `XA-08` code-signing enrollment, `boundary-wrappers` (`secret_wrapper`, `single_use_wrapper`, `idempotency_primitives`), `canonical-codec` (`field_frame`, `evm_abi`), `protocol-products` (11 focused product node folders with `proptest`-backed `test-support` form generators and receipt-decoder conformance checks), `lattice-capability` (`bench.rs`), and `pairing-capability` / `hash-to-scalar-capability` / `pairing-protocol-capability` (`bench.rs`).

The **upstream family-port packages** grouping builds flat leaf-to-entry `*-port` packages (`declaration` → `error` → `dyn`-compatible `port` → `acceptance` → `call` → `reconcile` where irreversible → `test-support` stateful `port_substitute` and contract runners) across OS and saga-custody ports, cryptographic and delivery ports, ledger/storage/swarm ports (`chain-port/quorum_view`), and cipher/sidecar/host/IPC/CAS/package/ingest/custody/wallet/identity/payment/submission/claim/application-stage ports, while commissioning external cryptographic and `LI-01`/`LI-02` legal/export reviews in parallel.

The **concrete and adapter implementation ring** grouping builds three independent implementation tracks in parallel with zero edges between them and zero non-composition-root consumers: OS/saga-custody adapters and thin per-identifier cryptographic/cipher/delivery concretes (`bench.rs`, calibrating engineering velocity against the funding stop criterion), alongside swarm and storage adapters (`adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-discovery-*`, `adapter-seed-host-*`).
In parallel, the chain, host, custody, settlement, and stage track builds `adapter-chain-base` (privately owning and verifying the EVM Solidity Foundry suite on `$0.00` public-plaintext `Base` + mandatory initial `bytes64` `pq_key_commitment` anchors while deferring V2+ `Chain_PQ` work behind `chain-port`), `concrete-sidecar-stage` (`bench.rs`), host/CAS/custody/settlement/claim implementations, and `concrete-*-stage` packages.

The **orchestrator and core installer/daemon composition** grouping builds `plan-orchestrator` (`error`, `plan_intake`, `fold`, `saga_runner`, `completer`) and `settings-catalogue` (`catalogue`) over upstream ports alone, followed by `apps/installer`, `apps/daemon` (direct workspace instrumentation collector, named plan tests), and the demonstrable dogfood swarm-outage install checkpoint (`AS-29`).
The **onboarding shells, off-read-path services, and downstream calibration/E2E** grouping builds TypeScript `shells/{vscode-extension,npm-bootstrap}`, `apps/{desktop,cli,relayer,claim-verifier,seed-host,wasm-demo}` + static `site`, and unshipped downstream `apps/calibration` (`CD-07`, `AS-21`) and `apps/harness-demo` (`XA-05`, `XA-07`, `AS-17`, `AS-20`) (`publish = false`).
The **acceptance and release** grouping closes external cryptographic and `LI-01`/`LI-02` legal/export prerequisites, executes Transaction Flow Proof on the `Base` mainnet pilot (`AS-15`), passes `AS-01`–`AS-30` on clean machines, records the dogfood baseline, and releases.

Each milestone states its purpose, exact `Scope` (`<package>/<folder>` paths for source-unit milestones; exact subgroup package-cluster names for cluster milestones awaiting `refine`), `Entry` milestones, `Exit` proof by requirement and scenario identifier, deliverables, owner role, and what it unblocks.

# Pipeline Context

This document segments the system defined by [product-requirements.md](product-requirements.md), [system-architecture.md](system-architecture.md), [tech-stack.md](tech-stack.md), [technical-requirements.md](technical-requirements.md), and [master-plan.md](master-plan.md), and ordered by [dependency-map.md](dependency-map.md) (and [`./dependency-map/`](./dependency-map/README.md)), into provable milestones consumed directly by the orchestrated roles in [roles.md](../agents/process/roles.md).

Three repository rules ([docs/agents](../agents/index.md)) govern every milestone:
- **Relational addressing & stateless walk.** Milestones and groupings are addressed strictly by dependency role, never by ordinal, and progress is read directly by `orchestrate`'s walk over committed folders, module documentation (`Requirements:` tags and `@vN` branch contracts), and check/test outputs — with zero markdown status checkboxes ([workplan-structure.md](../agents/standards/structure/workplan-structure.md), [orchestration.md](../agents/process/orchestration.md)).
- **Flat node-folder source units & `refine`/`frame`/`plan` handoff.** Every source unit is one flat child node folder (`<package>/<folder>`) directly beneath `src/lib.rs` (Rust) or `src/` (TypeScript) with zero nested folders, zero `provides`/`index` barrels, and zero root re-exports ([boundaries.md](../agents/standards/structure/boundaries.md)). Milestones already mapped at `<package>/<folder>` granularity enter `frame` → `plan` → `generate` → `validate` → planning commit directly; milestones mapped as package-role clusters enter `refine` once every folder of their `Entry` milestones is reported done by the walk ([roles.md](../agents/process/roles.md)).
- **Intra-folder test-first order & single-folder node commits.** Each validated plan-only folder builds in dependency order (`interface` → `builders` → `tests` → `conformance checks & implementation` per [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md)) without touching any other folder, passes `orchestrate` checks/tests and `validate`, and closes in a single-folder **node commit** (or **coupled revision commit** for a released `@vN` signature correction).

# Selection Criteria

A milestone is drawn where all of the following hold:

- **It ends at a provable boundary.** Its exit cites requirement rows and acceptance scenarios proven through tagged `Covers:` unit tests/doctests and the applicable composable contract, port, plan, outer-boundary, or isolated E2E verification tier ([tests.md](../agents/standards/testing/tests.md), [integration.md](../agents/standards/testing/scopes/integration.md), [e2e.md](../agents/standards/testing/scopes/e2e.md)).
- **Its `Entry` milestones are complete before it starts.** `refine` and `frame` select a milestone only when `orchestrate`'s walk reports every folder of every named `Entry` milestone done.
- **Its `Entry` conditions are compile-time and authoring dependencies alone.** Live network deployments, scheduled `orchestrate` live port-verification runs, per-folder `bench.rs` baselines, and `apps/calibration` sweeps follow [dependency-map.md](dependency-map.md)'s `# Runtime sequence` and order zero source-unit milestones (`apps/calibration` and `apps/harness-demo` stand strictly downstream of every application port, concrete, adapter, and plan they drive).
- **It partitions the dependency-map subgroups cleanly.** Every `<package>/<folder>` source-unit row and every package-role cluster across the ten peer subgroup files in [`./dependency-map/`](./dependency-map/README.md) belongs to its owning milestone's `Scope` with zero straddling and zero unmapped dependencies.
- **Code-authoring vs. execution-only closure.** Code-authoring milestones close when every folder in `Scope` is committed and `validate`-approved; execution-only milestones (`Demonstrable dogfood milestone` and the `Acceptance and release` gates) close on their recorded release-evidence artifacts.
- **Stop criteria sit where first evaluable.** Velocity/funding calibration across initial foundation, family-port, and cryptographic-concrete completions, external cryptographic and `LI-01`/`LI-02` legal/export closure before `Transaction flow proof`, and guardrail enforcement at `Clean-machine acceptance run` each carry explicit halt rules.
- **One owner role.** Owner roles match [product-requirements.md](product-requirements.md) and [success-metrics.md](success-metrics.md).
- **Strict three-ring package isolation.** Family-port packages (`*-port`) expose `dyn`-compatible 3-arity ports, concrete-independent `<Family>Error` (`<Family>Disposition` + opaque member source + single-use move recovery), `acceptance`, `call`, `reconcile`, and `test-support` `port_substitute`s; algebraic capabilities sit below concretes (never as families); and each selectable `concrete-*` or `adapter-*` is its own thin package (`settings` [including zero-setting refusals] → `declaration` or `service_declaration` → `error` → `concrete` or `adapter`) imported solely by composition roots ([families.md](../agents/standards/families.md)).

# Shared Infrastructure

Built once in foundational or upstream producer milestones and consumed downstream:

| Infrastructure | Provides | Built in |
| --- | --- | --- |
| Three-ring workspace & strict lint/doc gates | Root `Cargo.toml` (`[patch.crates-io]` `librqbit` overlay on `chaintorrent-overlay`), `rust-toolchain.toml`, `clippy.toml`, `deny.toml`; workspace lints forbidding `unsafe_code` and `clippy::as_conversions` across **all** files (`mock.rs`, tests, and `bench.rs` included; single module-level `allow` rule) and denying `unwrap_used`/`expect_used`/`panic` in production; `cargo doc --no-deps --document-private-items --all-features` and `typedoc` / `deno doc --lint` (CLI flag allowances only while plan-only folders exist) | Workspace, lint/doc-check, and CI bootstrap |
| Ephemeral 3-OS CI (Windows, macOS, Linux) | `.github/workflows/*` running Rust type/lint/doc/test checks (`--all-targets --all-features`), `cargo-audit`/`cargo-deny`, private `adapter-chain-base` Foundry (`forge build`, `forge fmt --check`, `forge test`), TypeScript (`tsc --noEmit`, `eslint`, doc checks), `cargo-fuzz`, and isolated packaged E2E | Workspace bootstrap & owning adapter/shell milestones |
| Boundary wrappers & canonical codecs | `boundary-wrappers` (`secret_wrapper` rendering only closed form descriptors + `zeroize` + keyed digest, `!Clone` `single_use_wrapper`, `idempotency_primitives`) and algebraic-capability `canonical-codec` (`field_frame`, `evm_abi` via `alloy-primitives` + `alloy-sol-types`) | Boundary wrappers and canonical codecs |
| Protocol boundary products & form generators | `protocol-products` (`deployment_identity`, `piece_geometry`, `merkle_commitment`, `key_commitment`, `swarm_locators`, `credential_forms`, `capsule_and_key_forms`, `envelope_and_pop_forms`, `delivery_statements`, `intent_and_voucher_forms`, `compatibility_suite`) with closed form descriptors, private canonical encodings, encoders, receipt decoders, and `proptest`-backed `test-support` form builders + shrinking malformed-encoding generators | Multi-family protocol products |
| OS & saga-custody process-boundary ports | `{entropy,clock,filesystem,idempotency-store,at-rest-cipher,operator-escalation}-port` + stateful `port_substitute`s and `adapter-{entropy,clock,filesystem}-os`, `adapter-idempotency-store-redb` (`FencingToken` leases, data-only outcomes), `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc` | OS and saga-custody family ports & implementation milestones |
| Sponge/Merkle, KDF, & algebraic lattice/pairing substrate | `hashing-port` (`concrete-hashing-ct-merkle` `CT-MERKLE-512-4K-V1` `cSHAKE256-512` + `SHAKE256` & classical `concrete-hashing-blake3-bao`), `kdf-port` (`concrete-kdf-kmac256` `NIST SP 800-185` & classical `concrete-kdf-blake3-keyed`), and algebraic capabilities `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability` (`bench.rs`) | Lattice algebraic capabilities; Pairing and scalar algebraic capabilities; Cryptographic ports & concretes |
| Direct workspace instrumentation facade | `tracing` spans and secret-free `RO-03`–`RO-08` metrics emitted directly in every Rust and TypeScript module (`secret_wrapper` rendering only form descriptors; zero `telemetry` adapter family) with collector configured at `apps/*` composition roots ([instrumentation.md](../agents/standards/code/instrumentation.md)) | Workspace bootstrap & composition-root milestones |
| Private chain counterpart & 3-mode port verification | `adapter-chain-base` private EVM Solidity Foundry suite (`Anvil`, `Base` Sepolia) verified against `protocol-products` generators, deterministic fixtures, and scheduled `orchestrate` live port verification | `chain-port` & `adapter-chain-base` milestones |
| Code signing (`XA-08`, `S30`) & `XA-11` TLS 1.3 | Apple Developer ID + notarization, Microsoft Authenticode, and Sigstore `cosign` enrolled at bootstrap (`artifact-verifier-port`); `rustls` (`aws-lc-rs`) `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned pure `ML-DSA-87` on project endpoints | Workspace bootstrap, host adapters, & service composition roots |
| In-package `bench.rs`, `apps/calibration`, & `apps/harness-demo` | Per-folder external `harness = false` `bench.rs` microbenchmarks (`dev-dependencies` only, zero `mod bench;`, `E93`), unshipped downstream `apps/calibration` (`CD-07`, `AS-21`), and unshipped isolated `apps/harness-demo` (`AS-01`–`AS-30`, `XA-05`, `XA-07`) (`publish = false`) | Benchmarked capability/concrete folders & downstream calibration/E2E milestones |

# Milestones

Within each delivery grouping, milestones are listed in dependency order; where two milestones are independent along acyclic edges, their `Entry` lines state so explicitly.

## Foundation, shared products, and algebraic capabilities grouping

Mapped completely at flat `<package>/<folder>` source-unit resolution in [foundation-and-core-primitives.md](./dependency-map/foundation-and-core-primitives.md) with zero process-boundary dependencies.

### Workspace, lint/doc-check, and CI bootstrap

**Purpose.** Establish the root Cargo and TypeScript workspace manifests, strict lint and private+public documentation-check gates, ephemeral 3-OS CI, and early code-signing enrollments before `frame` registers plan-only packages.

**Scope.** Workspace foundation prerequisites (containing zero `<package>/<folder>` source units; `frame` registers each plan-only package into the root workspace manifest as subsequent milestones open):
- Virtual `Cargo.toml` (`packages/*`, `apps/*`, workspace lint table forbidding `unsafe_code` and `clippy::as_conversions` across all files and denying `unwrap_used`, `expect_used`, and `panic` in production code, plus `[patch.crates-io]` `librqbit` overlay on `https://github.com/tsylvester/rqbit` branch `chaintorrent-overlay`), `rust-toolchain.toml`, `clippy.toml`, `deny.toml` (`LI-01`), TypeScript workspace configuration (`shells/*`), and `.gitignore`.
- `.github/workflows/rust.yml` on ephemeral Windows, macOS, and Linux runners executing `cargo fmt --check`, `cargo check --all-targets --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo doc --no-deps --document-private-items --all-features`, tests, `cargo-deny`, and `cargo-audit`; Apple Developer ID, Microsoft Authenticode, and Sigstore `cosign` enrollments (`XA-08`) initiated in parallel.

**Entry.** None.

**Exit.** Workspace passes `cargo fmt --check`, `cargo check --all-targets --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo doc --no-deps --document-private-items --all-features`, `cargo-deny`, and `cargo-audit` across Windows, macOS, and Linux (`XA-07`, `NF-M07`, `LI-01`), and `XA-08` code-signing enrollments are filed.

**Deliverables.** Root workspace manifests, lint/advisory configurations, `.github/workflows/rust.yml`, and filed `XA-08` signing enrollments.

**Owner.** Project lead with the platform implementer.

**Unblocks.** Boundary wrappers and canonical codecs, and every downstream milestone.

### Boundary wrappers and canonical codecs

**Purpose.** Build the root secret, single-use, and idempotency wrappers (`boundary-wrappers`) and deterministic field/EVM ABI codecs (`canonical-codec`) with zero upstream package dependencies.

**Scope.** Source units in [foundation-and-core-primitives.md](./dependency-map/foundation-and-core-primitives.md):
- `boundary-wrappers/secret_wrapper` (`zeroize`-on-drop, `tiny-keccak` keyed digest for idempotency `InputFingerprint` without raw-byte exposure, **form-descriptor-only** `Debug`/`Display` rendering, test-only `subtle` constant-time equality), `boundary-wrappers/single_use_wrapper` (`!Clone` move-only wrapper, borrow-only receipt decode, single `commit`, test-only constant-time equality), and `boundary-wrappers/idempotency_primitives` (`StageIdempotencyKey` carrying issue time, monotonic `FencingToken`, `InputFingerprint`, data-only outcome-record envelopes).
- `canonical-codec/field_frame` (`FieldFrame` and `ICanonicalWordCodec` deterministic field-count and per-index field-kind framing with lowest-index refusals) and `canonical-codec/evm_abi` (32-byte word canonical EVM ABI via pure-data `alloy-primitives` + `alloy-sol-types`: `FixedBytes20` as `bytes20`, two-word `bytes64`).

**Entry.** Workspace, lint/doc-check, and CI bootstrap.

**Exit.** `XA-01`, `CR-07`, `IW-04`, `XA-03`, `CR-03`, `CR-04`, `CR-09`, and `LC-13`: `secret_wrapper` renders solely its form descriptor and zeroizes on drop; `single_use_wrapper` enforces `!Clone` single commit; and `canonical-codec` round-trips 32-byte EVM frames while refusing non-canonical padding and trailing bytes.

**Deliverables.** Committed `boundary-wrappers` and `canonical-codec` packages.

**Owner.** Cryptography implementer.

**Unblocks.** Multi-family protocol products; Lattice algebraic capabilities; Pairing and scalar algebraic capabilities; OS and saga-custody family ports.

### Multi-family protocol products

**Purpose.** Define every multi-family boundary product (`protocol-products`) across 11 focused flat child node folders with closed bounded form descriptors, private canonical encodings, form encoders, receipt-decoder conformance checks, and `proptest`-backed `test-support` form generators.

**Scope.** Source units in [foundation-and-core-primitives.md](./dependency-map/foundation-and-core-primitives.md):
- `protocol-products/deployment_identity` (`PrincipalId`, `EntitlementId`, `IntervalIndex`, `SettlementTierIdentifier`, `PaymentAssetId`, `ContentTermsProduct` `LI-01`), `protocol-products/piece_geometry`, `protocol-products/merkle_commitment` (`CT-MERKLE-512-4K-V1` `4 KiB`-leaf `Public`/`Keyed`/`Absent` and classical `BLAKE3`/`Bao` `1 KiB`-leaf forms refusing all-zero roots), `protocol-products/key_commitment` (`uint16` `SignatureSchemeId`, `bytes64` handshake/`pq_key_commitment`, RFC 8785 JCS `DidDocumentAnchor`, and `TlsProfileDescriptor` `XA-11`), and `protocol-products/swarm_locators` (`SwarmLocatorProduct` and `CandidatePeerProduct`).
- `protocol-products/credential_forms` (`IdentityScope`, `AlgebraicCapabilityChoice`, parameter-set and credential/witness forms), `protocol-products/capsule_and_key_forms` (`CapsuleProduct` and single-use/wrapped `PieceGroupKeyProduct`), and `protocol-products/envelope_and_pop_forms` (`EnvelopeAlgebraIdentifier`, `EnvelopePublicKeyProduct`, `T1`/Schnorr/dual PoP, and `EnvelopeProduct`).
- `protocol-products/delivery_statements` (`VerifierForm`, `DeliveryStatementVersion`, `ChainedSchnorr`/`UnchainedLnp22`/`AlternativeDConjunctive` delivery statements and proofs), `protocol-products/intent_and_voucher_forms` (explicit-nonce `SignedIntentProduct` and dual-signed `CT-CLAIM-VOUCHER-V1` `ClaimVoucherProduct`), and `protocol-products/compatibility_suite` (immutable compatibility-statement and deployment hash-card forms).

**Entry.** Boundary wrappers and canonical codecs.

**Exit.** `XA-01`, `XA-11`, `IC-05`, `IC-09`, `CR-01`, `CR-02`, `CR-04`, `CR-06`–`CR-09`, `CD-01`, `CD-02`, `CD-08`, `EC-02`, `SW-01`, `SW-02`, `SW-04`, `IW-03`, `IW-05`, `LC-04`, `LC-08`, `LC-10`, `LC-13`, `PC-03`, `LI-01`, `S32`, `S42`, and `X33`: every instance emitted by every `test-support` seeded form builder passes its receipt-decoder conformance check, and every shrinking malformed-encoding case fails with a value refusal (persisting minimal regression fixtures replayed first).

**Deliverables.** Committed `protocol-products` package and `test-support` form builders/malformed-encoding generators.

**Owner.** Cryptography implementer.

**Unblocks.** Lattice algebraic capabilities; Pairing and scalar algebraic capabilities; all upstream family-port milestones.

### Lattice algebraic capabilities

**Purpose.** Build the shared pure-Rust structured-lattice algebraic capability (`lattice-capability`) strictly below post-quantum and `Alternative D` concretes with zero `pairing-capability` dependency and deterministic `bench.rs` microbenchmarks.

**Scope.** Source units in [foundation-and-core-primitives.md](./dependency-map/foundation-and-core-primitives.md):
- `lattice-capability/ntt_ring` (`bench.rs`), `lattice-capability/discrete_gaussian` (`bench.rs`), `lattice-capability/mp12_trapdoor` (`bench.rs`), `lattice-capability/c12_mp_kem`, `lattice-capability/abdlop_commitment`, `lattice-capability/mlwe_envelope_pop`, `lattice-capability/lnp22_ve_prover`, and `lattice-capability/lnp22_ve_verifier`.

**Entry.** Multi-family protocol products. Independent of `Pairing and scalar algebraic capabilities` and upstream family-port milestones.

**Exit.** `CR-04`, `CR-07`–`CR-09`, `CR-11`, `CD-01`–`CD-03`, `CD-08`, `LC-08`, `X29`, `X31`, `E93`, and `E94`: constant-time `R_p = Z_p[X]/(X^{256}+1)` (`p ≡ 5 mod 8`) NTT/radix-`2^{18}` arithmetic, `[MP12]` trapdoor `T_0` setup zeroizing `R_Z`, `I_ν` `a_head` reconstruction, `∞`-hop 1D coset `reissue` (`R09`), `ABDLOP` commitments, `T1` short-key PoP, exact (`c_bar = 1`) `E77`+`E84` 512-bit round-chained QROM Fiat–Shamir 1-step unchained `E_n` proof/verification (zero outer `FS[Π^t]` `X31`), and clean `bench.rs` execution.

**Deliverables.** Committed `lattice-capability` package with external `bench.rs` targets.

**Owner.** Cryptography implementer.

**Unblocks.** `concrete-kem-c12-mp`, `concrete-kem-dual-c12-bls12-381`, `concrete-envelope-mlwe`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, `concrete-proof-lnp22-ve`, and `concrete-proof-dual-lnp22-schnorr-bls12-381`.

### Pairing and scalar algebraic capabilities

**Purpose.** Build the generic classical pairing, scalar-hash, and pairing-protocol algebraic capabilities (`pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`) strictly below pairing-based concretes, with deterministic in-package `bench.rs` microbenchmarks.

**Scope.** Source units in [foundation-and-core-primitives.md](./dependency-map/foundation-and-core-primitives.md):
- `pairing-capability/pairing_trait`, `pairing-capability/bn254_arkworks` (`bench.rs`), `pairing-capability/bn254_halo2curves` (`bench.rs`), `pairing-capability/bls12_381_arkworks` (`bench.rs`), and `pairing-capability/bls12_381_halo2curves` (`bench.rs`).
- `hash-to-scalar-capability/scalar_hash_trait` and `hash-to-scalar-capability/keccak256_scalar` (`bench.rs`, `tiny-keccak` + `crypto-bigint`, zero `pairing-capability` dependency).
- `pairing-protocol-capability/bb1_kem`, `pairing-protocol-capability/elgamal_envelope`, `pairing-protocol-capability/schnorr_prover`, and `pairing-protocol-capability/schnorr_verifier`.

**Entry.** Multi-family protocol products. Independent of `Lattice algebraic capabilities`.

**Exit.** `CR-04`, `CR-08`–`CR-11`, `CD-01`–`CD-03`, `CD-08`, `LC-08`, and `E93`: subgroup rejection, exact `(p^12 - 1)/r` target-group byte equality across `arkworks` 0.6.0 and `halo2curves` 0.10.0 (`num-bigint` 0.4.8 in tests), CFRG base-point vectors, `keccak256_scalar` modulus reduction, and clean `bench.rs` microbenchmark execution.

**Deliverables.** Committed `pairing-capability`, `hash-to-scalar-capability`, and `pairing-protocol-capability` packages with external `bench.rs` targets.

**Owner.** Cryptography implementer.

**Unblocks.** Classical and `Alternative D` thin concretes; `adapter-chain-base`.

## Upstream family-port packages grouping

External cryptographic review and parallel `LI-01`/`LI-02` legal and `AES-256`/lattice/pairing export review start when this grouping begins. Every `*-port` package builds leaf-to-entry (`declaration` → `error` → `dyn`-compatible `port` → `acceptance` → `call` → `reconcile` where irreversible → `test-support` `port_substitute` and contract runners) with zero concrete or vendor types.

### OS and saga-custody family ports

**Purpose.** Establish the dynamically dispatchable process-boundary family ports and stateful `port_substitute`s for OS randomness, time, atomic filesystem I/O, fencing-token lease custody, at-rest custody encryption, and unresolvable-lease operator escalation.

**Scope.** Source units in [process-and-custody-ports.md](./dependency-map/process-and-custody-ports.md):
- `entropy-port/declaration`, `entropy-port/error`, `entropy-port/port`, `entropy-port/acceptance`, `entropy-port/call`, `entropy-port/port_substitute`.
- `clock-port/declaration`, `clock-port/error`, `clock-port/port`, `clock-port/acceptance`, `clock-port/call`, `clock-port/port_substitute`.
- `filesystem-port/declaration`, `filesystem-port/error`, `filesystem-port/port`, `filesystem-port/acceptance`, `filesystem-port/call`, `filesystem-port/reconcile`, `filesystem-port/port_substitute`.
- `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, `idempotency-store-port/acceptance`, `idempotency-store-port/call`, `idempotency-store-port/port_substitute`.
- `at-rest-cipher-port/declaration`, `at-rest-cipher-port/error`, `at-rest-cipher-port/port`, `at-rest-cipher-port/acceptance`, `at-rest-cipher-port/call`, `at-rest-cipher-port/port_substitute`.
- `operator-escalation-port/declaration`, `operator-escalation-port/error`, `operator-escalation-port/port`, `operator-escalation-port/acceptance`, `operator-escalation-port/call`, `operator-escalation-port/reconcile`, `operator-escalation-port/port_substitute`.

**Entry.** Multi-family protocol products. Independent of `Cryptographic and delivery family ports`.

**Exit.** `CR-05`, `CR-07`, `IW-05`, `SI-05`, `PR-04`, `XA-03`, `XA-04`, `XA-06`, `XA-10`, and `RO-05`: every port trait is `dyn`-compatible and passes its reusable port-contract runner over its stateful `port_substitute` (including monotonic `FencingToken` rejection, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `ReplayedFailure` over data-only outcome records, and pre-custody `single_use_wrapper` move recovery).

**Deliverables.** Committed `{entropy,clock,filesystem,idempotency-store,at-rest-cipher,operator-escalation}-port` packages.

**Owner.** Daemon implementer with the cryptography implementer.

**Unblocks.** Ledger, storage, and swarm family ports; Host, CAS, custody, settlement, and application-stage family ports; OS/saga-custody adapters and cryptographic concretes; `plan-orchestrator`.

### Cryptographic and delivery family ports

**Purpose.** Establish the `dyn`-compatible family ports (`hashing-port`, `kdf-port`, `signature-port`, `chain-forms-port`, `kem-port`, `envelope-port`, `proof-port`) with zero leaked algebraic types and reusable `test-support` producer/consumer contract runners.

**Scope.** Source units in [cryptographic-delivery-families.md](./dependency-map/cryptographic-delivery-families.md):
- `hashing-port/declaration`, `hashing-port/error`, `hashing-port/port`, `hashing-port/acceptance`, `hashing-port/call`.
- `kdf-port/declaration`, `kdf-port/error`, `kdf-port/port`, `kdf-port/acceptance`, `kdf-port/call`.
- `signature-port/declaration`, `signature-port/error`, `signature-port/port`, `signature-port/acceptance`, `signature-port/call`.
- `chain-forms-port/declaration`, `chain-forms-port/error`, `chain-forms-port/port`, `chain-forms-port/acceptance`, `chain-forms-port/call`.
- `kem-port/declaration`, `kem-port/error`, `kem-port/port`, `kem-port/acceptance`, `kem-port/call`.
- `envelope-port/declaration`, `envelope-port/error`, `envelope-port/port`, `envelope-port/acceptance`, `envelope-port/call`.
- `proof-port/declaration`, `proof-port/error`, `proof-port/port`, `proof-port/acceptance`, `proof-port/call`.

**Entry.** Multi-family protocol products. Independent of `OS and saga-custody family ports`.

**Exit.** `IC-05`, `CR-02`–`CR-05`, `CR-08`, `CR-09`, `CR-11`, `CD-01`, `CD-02`, `CD-08`, `EC-02`, `SW-04`, `LC-08`, `LC-13`, `PR-02`, `IW-05`, `S32`, `S40`, and `X33`: `kem-port/acceptance` refuses holder-assisted grant authorship under `EntitlementScope` (`CD-08`), `signature-port/acceptance` enforces `0` `secp256k1` rotation/migration authority (`X33`), `proof-port/acceptance` checks cross-slot KEM/envelope/chain-forms/`VerifierForm` agreement (including `Alternative D` `S32`), and unconsumed `single_use_wrapper` inputs recover by move on refusal.

**Deliverables.** Committed `{hashing,kdf,signature,chain-forms,kem,envelope,proof}-port` packages.

**Owner.** Cryptography implementer.

**Unblocks.** Ledger, storage, and swarm family ports; Payload-cipher and header-sidecar family ports; Host, CAS, custody, settlement, and application-stage family ports; cryptographic and chain concretes/adapters; `plan-orchestrator`.

### Ledger, storage, and swarm family ports

**Purpose.** Establish `chain-port` (including 2-of-3 `quorum_view`), `storage-port`, `transport-port`, `discovery-port` (`admit_peers` and `aggregate`), and `seed-host-port` (`reconcile`) with data-only cross-family products and stateful `port_substitute`s.

**Scope.** Source units in [ledger-and-swarm-ports.md](./dependency-map/ledger-and-swarm-ports.md):
- `chain-port/declaration`, `chain-port/error`, `chain-port/port`, `chain-port/acceptance`, `chain-port/call`, `chain-port/quorum_view`, `chain-port/port_substitute`.
- `storage-port/declaration`, `storage-port/error`, `storage-port/port`, `storage-port/acceptance`, `storage-port/call`, `storage-port/port_substitute`.
- `transport-port/declaration`, `transport-port/error`, `transport-port/port`, `transport-port/acceptance`, `transport-port/call`, `transport-port/port_substitute`.
- `discovery-port/declaration`, `discovery-port/error`, `discovery-port/port`, `discovery-port/acceptance`, `discovery-port/admit_peers`, `discovery-port/aggregate`, `discovery-port/call`, `discovery-port/port_substitute`.
- `seed-host-port/declaration`, `seed-host-port/error`, `seed-host-port/port`, `seed-host-port/acceptance`, `seed-host-port/call`, `seed-host-port/reconcile`, `seed-host-port/port_substitute`.

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports.

**Exit.** `IC-05`, `LC-01`, `LC-03`, `LC-04`, `LC-06`, `CD-04`, `LI-01`, `XA-03`, `XA-06`, `SW-01`–`SW-07`, `EC-02`, `EC-08`, `PR-05`, `BS20`, and `X33`: `chain-port/quorum_view` enforces 2-of-3 agreement within `τ_soft` via `clock-port` (failing closed on divergence or staleness); `transport-port` and `discovery-port` exchange strictly typed locator and verified-piece products with zero shared engine handle; `discovery-port/admit_peers` rejects bogon/malformed peers; and all five `port_substitute`s pass their port-contract runners.

**Deliverables.** Committed `{chain,storage,transport,discovery,seed-host}-port` packages.

**Owner.** Chain and daemon implementers.

**Unblocks.** Swarm/storage adapters; `adapter-chain-base`; host/custody/settlement/stage implementations; `plan-orchestrator` and `settings-catalogue`.

### Payload-cipher and header-sidecar family ports

**Purpose.** Establish `cipher-port` (`AES-256-CTR` `64/64` counter layout) and `sidecar-stage-port` (nonce-unique `DerivationContext` and pre-decapsulation manifest/sidecar validation port) at flat `<package>/<folder>` source-unit resolution.

**Scope.** Source units in [host-and-stage-ports.md](./dependency-map/host-and-stage-ports.md):
- `cipher-port/declaration`, `cipher-port/error`, `cipher-port/port`, `cipher-port/acceptance`, `cipher-port/call`.
- `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, `sidecar-stage-port/port`, `sidecar-stage-port/acceptance`, `sidecar-stage-port/call`.

**Entry.** Cryptographic and delivery family ports.

**Exit.** `IC-05`, `CR-01`, `CR-05`, `CR-06`, `CR-07`, `CR-11`, and `EC-01`: `2^68` addressable-byte and alignment bounds enforced, nonce-unique `DerivationContext` proven, and unconsumed single-use piece-group keys returned by move on refusal.

**Deliverables.** Committed `cipher-port` and `sidecar-stage-port` packages.

**Owner.** Cryptography implementer.

**Unblocks.** `concrete-cipher-aes-256-ctr`; `concrete-sidecar-stage`; stage concretes; `plan-orchestrator`.

### Host, CAS, custody, settlement, and application-stage family ports

**Purpose.** Define the remaining family-port packages for local host/IPC/installer boundaries, CAS/package-host/ingest, custody/wallet/identity, payment/submission/publisher-proof/claim-verifier, and bounded application plan stages.

**Scope.** Family-port package clusters in [host-and-stage-ports.md](./dependency-map/host-and-stage-ports.md), refined into flat `<package>/<folder>` rows by `refine` ahead of `frame`:
- Host & installer ports: `platform-paths-port`, `ipc-port`, `lifecycle-port`, `artifact-verifier-port`, `redirect-port`.
- CAS, package-host, & ingest ports: `cas-port`, `package-host-port`, `ingest-port`.
- Custody, wallet, & identity ports: `custody-port`, `wallet-port`, `identity-port`.
- Settlement & claim ports: `payment-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`.
- Application plan-stage ports: `identity-stage-port`, `first-finder-stage-port`, `delivery-stage-port`, `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, `claim-stage-port`.

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports.

**Exit.** `XA-01`, `SI-01`–`SI-20`, `IC-01`–`IC-08`, `PR-01`–`PR-12`, `EC-01`–`EC-08`, `FF-01`–`FF-09`, `CD-01`–`CD-06`, `CD-08`, `IW-01`–`IW-07`, `LC-03`, `LC-05`, `LC-09`, `LC-10`, `LC-13`, `PC-01`–`PC-07`, `LI-01`, `RO-01`, `RO-02`, `XA-02`, `XA-03`, `XA-06`, `XA-08`–`XA-11`, `S30`, `S42`, `X33`, and `LC08` port declarations, `reconcile` surfaces, and `port_substitute`s validated.

**Deliverables.** Committed host, CAS, custody, settlement, and `*-stage-port` packages.

**Owner.** Daemon and platform implementers.

**Unblocks.** Host, custody, settlement, and stage implementations; `plan-orchestrator` and `settings-catalogue`.

## Concrete and adapter implementation ring grouping

Every `concrete-*` and `adapter-*` package (`settings` [including zero-setting admissions refusing extra keys] → static `declaration` or read-only pre-fold `service_declaration` → `error` → `concrete` or `adapter`) depends strictly inward on upstream products, algebraic capabilities, and `*-port` packages, carries zero edges to peer implementation packages, and is imported solely by composition roots.

### Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations

**Purpose.** Build the primary OS CSPRNG adapter and Category 5 post-quantum cryptographic concretes (`CT-MERKLE-512-4K-V1`, `KMAC256`, `ML-DSA-87`, and `[MP12]` `C12-MP` KEM over `lattice-capability` with zero `pairing-capability` dependency) at flat `<package>/<folder>` source-unit resolution, calibrating engineering velocity across initial foundation, port, and concrete node-folder completions.

**Scope.** Source units in [cryptographic-and-process-concretes.md](./dependency-map/cryptographic-and-process-concretes.md):
- `adapter-entropy-os/settings`, `adapter-entropy-os/declaration`, `adapter-entropy-os/error`, `adapter-entropy-os/adapter` (`rand_core`/`getrandom`).
- `concrete-hashing-ct-merkle/settings`, `concrete-hashing-ct-merkle/declaration`, `concrete-hashing-ct-merkle/error`, `concrete-hashing-ct-merkle/tree_engine`, `concrete-hashing-ct-merkle/concrete` (`bench.rs`; `tiny-keccak` `cSHAKE256-512` + `SHAKE256`, `4 KiB` leaves, `3.125%` outboard, `u64le(i)`, `u64le(total_len)`, `0`-byte root check, universal `Public` `asset_root` & CAS key).
- `concrete-kdf-kmac256/settings`, `concrete-kdf-kmac256/declaration`, `concrete-kdf-kmac256/error`, `concrete-kdf-kmac256/concrete` (`bench.rs`; `NIST SP 800-185` `KMAC256` over `tiny-keccak`).
- `concrete-signature-ml-dsa-87/settings`, `concrete-signature-ml-dsa-87/declaration`, `concrete-signature-ml-dsa-87/error`, `concrete-signature-ml-dsa-87/concrete` (`bench.rs`; pure-Rust `fips204` 0.5.0 Category 5 `ML-DSA-87`, `ctx ≤ 255 B`, fixed inner `entropy-port` call).
- `concrete-kem-c12-mp/settings`, `concrete-kem-c12-mp/declaration`, `concrete-kem-c12-mp/error`, `concrete-kem-c12-mp/concrete` (`bench.rs`; thin pure-Rust `[MP12]` `Module-LWE` `AssetScope` `Alternative B` concrete over `lattice-capability/c12_mp_kem`, trapdoor `T_0` **`issuance secret`** with `R_Z` erased, `e_{rest}` reconstructing `a_head` mod `p`, 1D integer Gaussian `reissue` `R09`, `SHAKE256` `FO` capsules, 0-byte `checkCapsule`, zero `pairing-capability` dep).

**Entry.** Lattice algebraic capabilities; OS and saga-custody family ports; Cryptographic and delivery family ports.

**Exit.** `CR-02`, `CR-03`, `CR-05`, `CR-08`, `CR-11`, `CD-08`, `EC-02`, `SW-04`, `E93`, and `E94`: zero-setting admissions refuse extra keys; NIST CAVP/ACVP/Wycheproof vectors pass; `∞`-hop `reissue` preserves invariants (`R09`); reusable producer, consumer, and port-contract runners pass; external `bench.rs` microbenchmarks execute cleanly; and upstream node-folder build velocity is calibrated.

**Stop criterion.** If velocity calibrated across the foundation, family-port, and primary cryptographic-concrete node folders shows remaining 3-OS packaging scope exceeds available project funding, or an unresolvable soundness flaw surfaces, progression halts here.

**Deliverables.** Committed `adapter-entropy-os` and `concrete-{hashing-ct-merkle,kdf-kmac256,signature-ml-dsa-87,kem-c12-mp}` packages with `bench.rs` baselines and calibrated velocity record.

**Owner.** Cryptography implementer; project lead for velocity/staffing gate.

**Unblocks.** `apps/installer`, `apps/daemon`, `apps/{relayer,claim-verifier,seed-host,wasm-demo,calibration,harness-demo}`, and external cryptographic review inputs.

### Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages

**Purpose.** Complete the remaining OS/saga-custody process-boundary adapters and all thin per-identifier classical, hybrid, and post-quantum signature, chain-forms, cipher, KEM, envelope, and delivery-proof concrete packages.

**Scope.** Thin concrete and adapter package clusters in [cryptographic-and-process-concretes.md](./dependency-map/cryptographic-and-process-concretes.md), refined into flat `<package>/<folder>` rows by `refine`:
- OS & saga-custody adapters: `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb` (`redb` 4.3.0 monotonic `FencingToken` leases, encrypted `single_use_wrapper` custody, data-only outcome records), `adapter-at-rest-cipher-aes-gcm` (`aes-gcm`), and `adapter-operator-escalation-ipc`.
- Hashing, KDF, signature, chain-forms, & cipher thin concretes: `concrete-hashing-blake3-bao` (`bench.rs`), `concrete-kdf-blake3-keyed` (`bench.rs`), `concrete-signature-ml-dsa-65`, `concrete-signature-composite-mldsa87-p384` (`RFC 10073` `.49`/`.46` `P-384` floor `S40`), `concrete-signature-ed25519`, `concrete-signature-secp256k1` (`Base` chain layer only `X33`), `concrete-chain-forms-evm` (`bytes20` + EIP-712 + `ChainedSchnorr`/`UnchainedLnp22` transcripts), and `concrete-cipher-aes-256-ctr` (`AES-256-CTR` `64/64`, `bench.rs`).
- Dual & classical KEM thin concretes: `concrete-kem-dual-c12-bls12-381` (`Alternative D` `EntitlementScope` `S32`, `bench.rs`), `concrete-kem-bb1-bls12-381-arkworks` (`bench.rs`), `concrete-kem-bb1-bls12-381-halo2curves` (`bench.rs`), `concrete-kem-bb1-bn254-arkworks` (`bench.rs`), and `concrete-kem-bb1-bn254-halo2curves` (`bench.rs`).
- Post-quantum, `Alternative D`, & classical envelope thin concretes: `concrete-envelope-mlwe` (`(seed_B, t_B)` + `T1` PoP + stream mask over `lattice-capability/mlwe_envelope_pop`, zero `pairing-capability` dep, `bench.rs`), `concrete-envelope-ml-kem-pairwise` (`Q17g` hedged `ML-KEM-1024` `0x0042`/`0x0051`, §7.2 `ek` check, `dk_pair` zeroization `IW-05`, `X33`, zero `pairing-capability` dep, `bench.rs`), `concrete-envelope-dual-mlwe-elgamal-bls12-381` (`Alternative D` `S32`, `bench.rs`), `concrete-envelope-elgamal-bls12-381-arkworks`, `concrete-envelope-elgamal-bls12-381-halo2curves`, `concrete-envelope-elgamal-bn254-arkworks`, and `concrete-envelope-elgamal-bn254-halo2curves`.
- Post-quantum, `Alternative D`, & classical delivery-proof thin concretes: `concrete-proof-lnp22-ve` (`E77` exact `c_bar = 1` + `E84` 512-bit round-chained QROM FS 1-step unchained `E_n` over `lattice-capability/{lnp22_ve_prover,lnp22_ve_verifier}`, zero outer `FS[Π^t]` `X31`, zero `pairing-capability` dep, `bench.rs`), `concrete-proof-dual-lnp22-schnorr-bls12-381` (`Alternative D` conjunctive `T3` proof `S32`, `bench.rs`), `concrete-proof-schnorr-bls12-381-arkworks` (`bench.rs`), `concrete-proof-schnorr-bls12-381-halo2curves` (`bench.rs`), `concrete-proof-schnorr-bn254-arkworks` (`bench.rs`), and `concrete-proof-schnorr-bn254-halo2curves` (`bench.rs`).

**Entry.** Lattice algebraic capabilities; Pairing and scalar algebraic capabilities; OS and saga-custody family ports; Cryptographic and delivery family ports; Payload-cipher and header-sidecar family ports.

**Exit.** `CR-01`–`CR-05`, `CR-07`–`CR-09`, `CR-11`, `CD-01`–`CD-03`, `CD-08`, `EC-06`, `LC-08`, `LC-13`, `IW-05`, `IW-07`, `SI-05`, `PR-04`, `XA-03`, `XA-04`, `XA-06`, `XA-10`, `RO-05`, `S32`, `S40`, `X29`, `X31`, `X33`, and `E93` proven via producer, consumer, and deterministic port-contract runners plus external `bench.rs` targets.

**Deliverables.** Committed OS/saga-custody adapter packages and all thin cryptographic/cipher/delivery concrete packages.

**Owner.** Cryptography and daemon implementers.

**Unblocks.** Composition-root milestones (`apps/*`).

### Swarm transport, peer discovery, storage, and seed-host adapters

**Purpose.** Implement crash-consistent `redb` table storage, `librqbit` soft-fork swarm transport with post-SHA-1 Merkle verification, data-only multi-source peer discovery, and `bytes64`-keyed owned/delegated ciphertext seed hosting at flat `<package>/<folder>` source-unit resolution.

**Scope.** Source units in [swarm-and-storage-adapters.md](./dependency-map/swarm-and-storage-adapters.md):
- `adapter-storage-redb/settings`, `adapter-storage-redb/declaration`, `adapter-storage-redb/error`, `adapter-storage-redb/adapter`.
- `adapter-transport-rqbit/settings`, `adapter-transport-rqbit/declaration`, `adapter-transport-rqbit/error`, `adapter-transport-rqbit/piece_verifier`, `adapter-transport-rqbit/adapter` (`librqbit` 9.0.1 `chaintorrent-overlay` kept strictly private; `MerkleStreamNative` reserved for V2).
- `adapter-discovery-local/settings`, `adapter-discovery-local/declaration`, `adapter-discovery-local/error`, `adapter-discovery-local/adapter`; `adapter-discovery-dht/settings`, `adapter-discovery-dht/declaration`, `adapter-discovery-dht/error`, `adapter-discovery-dht/adapter`; `adapter-discovery-pex/settings`, `adapter-discovery-pex/declaration`, `adapter-discovery-pex/error`, `adapter-discovery-pex/adapter`; `adapter-discovery-tracker/settings`, `adapter-discovery-tracker/declaration`, `adapter-discovery-tracker/error`, `adapter-discovery-tracker/adapter`; `adapter-discovery-seeder-map/settings`, `adapter-discovery-seeder-map/declaration`, `adapter-discovery-seeder-map/error`, `adapter-discovery-seeder-map/adapter` (reading authenticated `Deployment.locators` `BS20` via `chain-port/call` with zero Layer-1 `ip:port` or static seeder snapshots `BX09`/`BX12`).
- `adapter-seed-host-owned/settings`, `adapter-seed-host-owned/declaration`, `adapter-seed-host-owned/error`, `adapter-seed-host-owned/adapter`; `adapter-seed-host-rqbit/settings`, `adapter-seed-host-rqbit/declaration`, `adapter-seed-host-rqbit/error`, `adapter-seed-host-rqbit/adapter`.

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports.

**Exit.** `SW-01`–`SW-07`, `EC-02`, `ST-06`, `PR-05`, `XA-03`, `XA-10`, and `BS20`: SHA-1-passing Merkle-corrupt pieces rejected by `piece_verifier` before storage; `adapter-discovery-*` consumes locator data products alone with zero `adapter-transport-rqbit` dependency; random streaming Merkle challenges catch false delegated custody reports (`SW-04`); and deterministic port-contract runners pass across all nine packages.

**Deliverables.** Committed `adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-discovery-{local,dht,pex,tracker,seeder-map}`, and `adapter-seed-host-{owned,rqbit}` packages plus `librqbit` upstream hook PRs.

**Owner.** Daemon implementer.

**Unblocks.** `apps/{installer,daemon,relayer,claim-verifier,seed-host,harness-demo}`.

### Public-plaintext Base chain adapter and header-sidecar concrete

**Purpose.** Implement `adapter-chain-base` (privately encapsulating and verifying the complete EVM Solidity Foundry suite on public-plaintext `Base`) and `concrete-sidecar-stage` at flat `<package>/<folder>` source-unit resolution.

**Scope.** Source units in [host-custody-and-submission-adapters.md](./dependency-map/host-custody-and-submission-adapters.md):
- `adapter-chain-base/settings`, `adapter-chain-base/service_declaration` (pre-fold read-only capability session), `adapter-chain-base/error`, `adapter-chain-base/rpc_transport` (`XA-11` TLS 1.3 + `XA-10` backoff), `adapter-chain-base/abi_bindings`, `adapter-chain-base/archive_decoder`, and `adapter-chain-base/adapter` (`alloy` 2.5.0).
  - Privately owns and verifies the EVM Solidity Foundry suite inside `adapter-chain-base`: `ParameterSets`, `PairingLib` (`BLS12-381` `EIP-2537` & `BN254` `EIP-196`/`197`), `DeliveryVerifier`, `IdentityAccount` (`ERC-1271` + explicit `IntentNonce` `X33`), `Binding` (mandatory initial `bytes64` `pq_key_commitment` + `ML-DSA-87` rotation calldata guard), `$0.00` public-only `Registry` (`LC-03`, `LI-01` `contentTerms`), `Erc721Entitlement` (`LC-11`), `EnvelopeKeys` (`LC-08`), `Locks`, `Escrow` (`PC-02`), `Claims` (`CT-CLAIM-VOUCHER-V1` + `VoucherNonce`), `VerifierKeys` (`PC-07`), `P256AttestationVerifier` (`RIP-7212` `LC08`), `AdapterRegistry` (`R-14`), and `[Contract]Mock.sol`.
- `concrete-sidecar-stage/settings`, `concrete-sidecar-stage/declaration`, `concrete-sidecar-stage/error`, `concrete-sidecar-stage/wrap_unwrap` (`bench.rs`), `concrete-sidecar-stage/stage`.

**Entry.** Pairing and scalar algebraic capabilities; OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Payload-cipher and header-sidecar family ports.

**Exit.** `LC-01`–`LC-13`, `CR-06`, `CR-08`, `CR-09`, `CR-11`, `CD-03`, `CD-04`, `EC-01`, `PC-02`, `PC-03`, `PC-07`, `LI-01`, `XA-10`, `XA-11`, `BS20`, `R-14`, `X33`, `LC08`, and `AS-13`: `forge build`, `forge fmt --check`, `forge test`, `Slither`, and negative `R-27` (`X31`/`X33`) suites pass against `protocol-products` form builders and shrinking malformed-encoding generators; pre-fold `service_declaration` readers perform zero mutations; and `concrete-sidecar-stage` validates manifest/sidecar roots before any decapsulation.

**Deliverables.** Committed `adapter-chain-base` and `concrete-sidecar-stage` packages (with private Solidity counterpart suite and `bench.rs`).

**Owner.** Chain, contract, and cryptography implementers.

**Unblocks.** `apps/{daemon,installer,relayer,claim-verifier,seed-host,wasm-demo,calibration,harness-demo}` and scheduled `orchestrate` live port verification.

### Host, IPC, CAS, package-host, and upstream ingest adapters

**Purpose.** Build the 3-OS directory, authenticated `XA-02` IPC, persistent OS service-lifecycle, `XA-08` signed-artifact verification, compensable npm redirect, atomic `CT-MERKLE-512-4K-V1` tarball CAS, loopback npm registry, and `ECDSA P-256` upstream ingest adapter packages.

**Scope.** Adapter package clusters in [host-custody-and-submission-adapters.md](./dependency-map/host-custody-and-submission-adapters.md), refined into flat `<package>/<folder>` rows by `refine`:
- `adapter-platform-paths-linux`, `adapter-platform-paths-macos`, `adapter-platform-paths-windows`; `adapter-ipc-unix-socket`, `adapter-ipc-named-pipe`.
- `adapter-lifecycle-systemd`, `adapter-lifecycle-launchd`, `adapter-lifecycle-windows-service`, `adapter-lifecycle-scheduled-task`; `adapter-artifact-verifier-sigstore`, `adapter-artifact-verifier-authenticode`, `adapter-artifact-verifier-apple-notarization`; `adapter-redirect-npm`.
- `adapter-cas-filesystem` (64-byte `CT-MERKLE-512-4K-V1` `asset_root`, zero symlinks), `adapter-package-host-npm` (portable tarball URLs, evidence-checked alias lookup, zero metadata store), and `adapter-ingest-npm` (`LC08`).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Host, CAS, custody, settlement, and application-stage family ports.

**Exit.** `XA-01`, `SI-03`–`SI-07`, `IC-02`, `IC-03`, `IC-06`, `PR-01`, `PR-02`, `PR-04`–`PR-06`, `PR-09`, `FF-01`, `XA-02`, `XA-08`, `XA-09`, `S30`, and `LC08` proven across producer, consumer, and deterministic port-contract runners.

**Deliverables.** Committed host, IPC, lifecycle, artifact-verifier, redirect, CAS, package-host, and ingest adapter packages.

**Owner.** Platform and daemon implementers.

**Unblocks.** `apps/{installer,daemon,desktop,cli,claim-verifier,seed-host,harness-demo}`.

### Custody, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations

**Purpose.** Build the OS `keyring` custody and `Q17g` pairing packages, signing-only external wallet adapters (`Base` EIP-712), `W3C CID`/`AKP` DID identity concretes, `CAIP-19` `bytes64` payment adapters, explicit-`IntentNonce` submission adapters, publisher-proof adapters, and `CT-CLAIM-VOUCHER-V1` client adapter.

**Scope.** Concrete and adapter package clusters in [host-custody-and-submission-adapters.md](./dependency-map/host-custody-and-submission-adapters.md), refined into flat `<package>/<folder>` rows by `refine`:
- `adapter-custody-keyring` (`keyring` 4.2.0 `root`-only `holder_seed`, `R_Z`-erased `issuance secret`, lease-fenced upgrades `IW-02`) and `concrete-custody-q17g-pairing` (`Q17g` hedged `ML-KEM-1024` + `at-rest-cipher-port` `envelope_secrets` wrap, `dk_pair` erased `IW-05`).
- `adapter-wallet-eip1193`, `adapter-wallet-walletconnect` (`eip155` EIP-712 on `Base`, `IW-07`); `concrete-identity-publisher-authority`, `concrete-identity-escrow` (`W3C CID v1.0` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID `S42`).
- `adapter-payment-native`, `adapter-payment-contract-asset` (`CAIP-19` `bytes64` `payment_asset_id`); `adapter-submission-self-funded`, `adapter-submission-paymaster`, `adapter-submission-relayer` (`XA-11` TLS 1.3, explicit `IntentNonce` `X33`); `adapter-publisher-proof-provenance`, `adapter-publisher-proof-maintainer-oauth`; and `adapter-claim-verifier-attestor` (`XA-11` TLS 1.3 `CT-CLAIM-VOUCHER-V1`).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Host, CAS, custody, settlement, and application-stage family ports.

**Exit.** `IW-01`–`IW-07`, `LC-05`, `LC-10`, `LC-13`, `RO-01`, `RO-02`, `PC-01`–`PC-07`, `XA-11`, `S42`, and `X33` proven across producer, consumer, and deterministic port-contract runners.

**Deliverables.** Committed custody, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementation packages.

**Owner.** Daemon, cryptography, and chain implementers.

**Unblocks.** `apps/{installer,daemon,desktop,cli,relayer,claim-verifier,seed-host,calibration,harness-demo}`.

### Application plan-stage concretes

**Purpose.** Build the bounded application plan-stage concrete packages implementing identity lifecycle, non-blocking First Finder bootstrap, mint/resale/grant delivery, 2-of-3 quorum attempt/decrypt/interval-end zeroization, hedged `SI-20` resolution, compensable installation, `$0.00`- and `LI-01`-guarded `Base` publishing, and First-Finder-independent `CT-CLAIM-VOUCHER-V1` claims.

**Scope.** Stage concrete package clusters in [host-custody-and-submission-adapters.md](./dependency-map/host-custody-and-submission-adapters.md), refined into flat `<package>/<folder>` rows by `refine`:
- `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-mint-transfer`, `concrete-delivery-attempt-decrypt`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, and `concrete-claim-stage`.

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Payload-cipher and header-sidecar family ports; Host, CAS, custody, settlement, and application-stage family ports.

**Exit.** `SI-01`–`SI-20`, `IC-01`–`IC-08`, `PR-03`, `PR-06`–`PR-12`, `EC-01`–`EC-08`, `FF-01`–`FF-09`, `CD-01`–`CD-06`, `CD-08`, `IW-01`–`IW-07`, `CR-05`, `CR-07`, `LC-03`, `LC-09`, `PC-01`–`PC-07`, `LI-01`, `XA-03`, `XA-06`, `XA-10`, and `X33` proven via stage producer/consumer contract tests over upstream port substitutes.

**Deliverables.** Committed `concrete-{identity,first-finder,resolution,install,publish,claim}-stage` and `concrete-delivery-{mint-transfer,attempt-decrypt}` packages.

**Owner.** Daemon and platform implementers.

**Unblocks.** `apps/{installer,daemon,seed-host,wasm-demo,calibration,harness-demo}`.

## Orchestrator and core installer/daemon composition grouping

`plan-orchestrator` and `settings-catalogue` depend strictly on upstream shared products and family ports (`*-port`) with zero concrete or adapter dependencies, building at flat `<package>/<folder>` source-unit resolution ahead of the core `apps/installer` and `apps/daemon` composition roots.

### Pre-fold DAG orchestrator and unified settings catalogue

**Purpose.** Build the five-phase pre-fold DAG fold, flat saga runner, background lapsed-lease completer (`plan-orchestrator`), and unified `ST-01`–`ST-08` settings catalogue (`settings-catalogue`) over upstream ports alone.

**Scope.** Source units in [workflows-and-composition.md](./dependency-map/workflows-and-composition.md):
- `plan-orchestrator/error` (distinct `ConfigurationRefusal`, `ServiceDeclarationRefusal`, `CompositionRefusal`, and `OrchestratorError` carrying stage attribution, compensation errors, opaque source downcasting, and consuming `single_use_wrapper` extraction across failed and unexecuted DAG stages).
- `plan-orchestrator/plan_intake` (untrusted configuration narrowing and total identifier spelling mapping), `plan-orchestrator/declaration_graph` (declaration collection and inner-selection cycle check returning `CompositionRefusal`), `plan-orchestrator/fold` (pre-construction DAG fold over declarations and plan parameters enforcing per-stage family `acceptance`, service-adapter form expectations, single-use single-consumer uniqueness, crash-repetition plan admission, and `compensable`/`terminal`/`resumable` finality ordering), `plan-orchestrator/saga_runner` (flat DAG execution, run-level saga custody via `idempotency-store-port` and `at-rest-cipher-port`, reverse-topological compensation, and finalizers), and `plan-orchestrator/completer` (background lapsed-lease reconciliation and `operator-escalation-port` alerts).
- `settings-catalogue/declaration`, `settings-catalogue/error`, `settings-catalogue/admission`, `settings-catalogue/document_codec`, and `settings-catalogue/catalogue` (`ST-01`–`ST-08` typed schema definitions, `ST-08`/`LC-03`/`X33`/`XA-11` forbidden-setting refusals, secret-free versioned TOML export/import, store-migration coordination, and consent-trace records over `storage-port`).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Payload-cipher and header-sidecar family ports; Host, CAS, custody, settlement, and application-stage family ports.

**Exit.** `XA-01`, `IC-04`, `IC-05`, `IC-09`, `SI-10`, `SI-17`, `SI-19`, `ST-01`–`ST-08`, `XA-03`, `XA-04`, and `RO-05`: unmapped member spellings, declaration cycles, single-use multi-consumer edges, and uncompensated post-admission refusal orderings are refused before construction or side effects; reverse-topological compensation, single-use input recovery, and lapsed-lease completion pass over `port_substitute`s.

**Deliverables.** Committed `plan-orchestrator` and `settings-catalogue` packages.

**Owner.** Daemon implementer.

**Unblocks.** `apps/{installer,daemon,desktop,cli,relayer,claim-verifier,seed-host,wasm-demo,calibration,harness-demo}` and TypeScript `shells/*`.

### Shared installation coordinator and local daemon composition roots

**Purpose.** Wire the shared 3-OS installation coordinator (`apps/installer`) and single-instance machine daemon (`apps/daemon`) composition roots, direct workspace instrumentation collectors, named plan tests, and signed `cargo-dist` packages.

**Scope.** Composition-root clusters in [workflows-and-composition.md](./dependency-map/workflows-and-composition.md), refined into flat `<package>/<folder>` rows by `refine`:
- `apps/installer` (folding and executing compensable onboarding, `SI-20` consent/cache-only disclosures, store permissioning, OS service persistence, reversible npm redirect, active health probe, single-command repair, signed atomic update, and state-preserving uninstall plans, plus `cargo-dist` 0.32.0 artifacts verified under active `XA-08` signing keys).
- `apps/daemon` (pre-fold `adapter-chain-base` `service_declaration` collection, deepest-inner-first post-fold construction, driving `adapter-package-host-npm` and `XA-02` `adapter-ipc-*` listeners, direct workspace instrumentation collector `RO-03`–`RO-08`, and named plan tests covering `SI-20` cache-only resolution, hedged CAS/swarm/upstream resolution, non-blocking First Finder, identity binding/`Q17g` pairing/revocation, mint/resale/asset-scope grant delivery, 2-of-3 quorum decrypt + `HARD` zeroization, `$0.00`- and `LI-01`-guarded `Base` publishing, and `CT-CLAIM-VOUCHER-V1` claims).

**Entry.** Pre-fold DAG orchestrator and unified settings catalogue; Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations; Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages; Swarm transport, peer discovery, storage, and seed-host adapters; Public-plaintext Base chain adapter and header-sidecar concrete; Host, IPC, CAS, package-host, and upstream ingest adapters; Custody, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations; Application plan-stage concretes (`XA-08` signing keys active).

**Exit.** `SI-03`–`SI-20`, `IC-01`–`IC-09`, `ST-01`–`ST-04`, `ST-07`, `ST-08`, `PR-01`–`PR-12`, `FF-01`–`FF-09`, `CD-01`–`CD-06`, `CD-08`, `EC-01`–`EC-08`, `IW-01`–`IW-07`, `PC-01`–`PC-07`, `LI-01`, `RO-03`–`RO-08`, `XA-01`–`XA-04`, `XA-06`, `XA-08`–`XA-10`, and `AS-03`–`AS-14`, `AS-18`, `AS-19`, `AS-22`–`AS-26`, `AS-30` across Windows, macOS, and Linux.

**Deliverables.** Committed `apps/installer` and `apps/daemon` composition roots, named plan tests, and signed `cargo-dist` packages.

**Owner.** Daemon and platform implementers.

**Unblocks.** Demonstrable dogfood milestone; `shells/*` and `apps/{desktop,cli,calibration,harness-demo}`; Transaction flow proof.

### Demonstrable dogfood milestone: an install resolves against the swarm

**Purpose.** Observe the north star (`CT-MERKLE-512-4K-V1` CAS reuse), first-run independence, and install wall-clock on a real dogfood closure with upstream offline.

**Scope.** Execution-only milestone: a second clean identity on a second machine profile installs a First-Finder-ingested closure at registry speed (registering batched requests and prefetching ciphertext), goes offline while the first identity fulfils the grant, and then installs offline over the swarm with the registry unreachable (`AS-29`).

**Entry.** Shared installation coordinator and local daemon composition roots; Swarm transport, peer discovery, storage, and seed-host adapters.

**Exit.** `FF-08` and `AS-11`, `AS-24`, `AS-29`: north-star reuse, closure independence fraction, whole-command wall-clock, and authorization fraction recorded against baseline (`RO-06`).

**Deliverables.** Dogfood swarm-independence measurement record.

**Owner.** Project lead.

**Unblocks.** Empirical parameter tuning ahead of acceptance.

## Onboarding shells, off-read-path services, and downstream calibration/E2E grouping

Terminal composition-root clusters in [shells-services-and-release.md](./dependency-map/shells-services-and-release.md), refined in place into flat `<package>/<folder>` rows under `refine` once their `Entry` milestones close. Unshipped `apps/calibration` and `apps/harness-demo` (`publish = false`) stand strictly downstream of every application port, concrete, adapter, and plan they drive ([refine](../agents/process/roles/planning/refine.md)).

### Onboarding TypeScript shells and desktop/CLI control surfaces

**Purpose.** Ship the two primary developer onboarding shells (`shells/vscode-extension`, `shells/npm-bootstrap`) and the `Tauri 2` desktop and `clap` CLI control surfaces (`apps/desktop`, `apps/cli`) with identical settings, health, and `IC-10` accessibility parity.

**Scope.** Composition-root clusters in [shells-services-and-release.md](./dependency-map/shells-services-and-release.md):
- `shells/vscode-extension` (TypeScript flat child node folders under `src/`, explicit subpath `exports`, zero barrels, `unknown` runtime guards, `/test-support` outer-boundary integration tests, `IC-10` accessible views invoking `apps/installer` and `XA-02` `ipc-port`) and `shells/npm-bootstrap` (`postinstall`-free `npx chaintorrent` invoking signed `apps/installer`).
- `apps/desktop` (`Tauri 2` stable + plain TypeScript flat-folder webview, `IC-10`) and `apps/cli` (`clap`), exposing consent, `ST-01`–`ST-08` settings, `Q17g` pairing, device admission/revocation, custody upgrade/recovery, jobs, visible seeding archive, diagnostics, repair, and uninstall over `ipc-port`, `plan-orchestrator`, `settings-catalogue`, and `apps/installer`.

**Entry.** Shared installation coordinator and local daemon composition roots.

**Exit.** `SI-01` (`AS-01`), `SI-02` (`AS-02`), `SI-16`, `SI-19`, `IC-01`, `IC-04`, `IC-08`, `IC-10`, `RO-05`, `XA-04`, `PR-12`, `ST-01`–`ST-08`, `SW-07`, and `AS-28` (settings round-trip and store migration across every surface) across Windows, macOS, and Linux, with both onboarding shells converging on identical post-installation state.

**Deliverables.** Published `shells/{vscode-extension,npm-bootstrap}` on test channels and signed `apps/{desktop,cli}` packages.

**Owner.** Platform implementer.

**Unblocks.** Isolated full-stack E2E scenario runner and observability reconciliation; Clean-machine acceptance run.

### Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration

**Purpose.** Stand up the off-read-path `XA-11` sponsored relayer, `CT-CLAIM-VOUCHER-V1` claim-verifier service, persistent `SW-08` project seed host and static site, and zero-backend `wasm-bindgen` browser read-path demonstration.

**Scope.** Composition-root clusters in [shells-services-and-release.md](./dependency-map/shells-services-and-release.md):
- `apps/relayer` (`XA-11` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned pure `ML-DSA-87`, orchestrating `Base` ERC-4337 bundler/paymaster and relayer sponsorship plans via `plan-orchestrator` and `submission-port`, enforcing `LC-10` global per-window budgets, max liability caps, and per-identity closure limits while refusing nonzero locks `RO-02`).
- `apps/claim-verifier` (`XA-11` TLS 1.3, orchestrating `publisher-proof-port` verification and emitting `CT-CLAIM-VOUCHER-V1` under `concrete-signature-ml-dsa-87` `ctx = "chaintorrent.claim-voucher.v1"` with explicit `voucher_nonce` `X33`, dual-signed on `Base`, against revocable `VerifierKeys` `PC-03`–`PC-07`).
- `apps/seed-host` (`XA-11` TLS 1.3 persistent first seeder and credential-holding asset-scope grantor `SW-08` of the core closure `FF-09`), static education `site` (`LI-01`), and `apps/wasm-demo` (`wasm-bindgen` browser read-path root over `protocol-products`, `concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-kdf-kmac256`, `concrete-kem-{c12-mp,bb1-*}`, `concrete-sidecar-stage`, and `concrete-cipher-aes-256-ctr` against a bundled sample deployment).

**Entry.** Pre-fold DAG orchestrator and unified settings catalogue; Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations; Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages; Swarm transport, peer discovery, storage, and seed-host adapters; Public-plaintext Base chain adapter and header-sidecar concrete; Host, IPC, CAS, package-host, and upstream ingest adapters; Custody, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations; Application plan-stage concretes.

**Exit.** `LC-10`, `LC-13`, `RO-01`, `RO-02`, `PC-03`–`PC-07`, `CD-06`, `FF-09`, `SW-08`, `LI-01`, `XA-11`, `X33`, `AS-16`, and `AS-27`: budget-capped sponsorship and nonzero-lock refusal; First-Finder-absent multi-version claim and sidecar addition with signature-malleated replay rejected; core-closure grants served with other holders offline and resolution succeeding with `apps/seed-host` unreachable; and offline browser `apps/wasm-demo` execution.

**Deliverables.** Committed `apps/{relayer,claim-verifier,seed-host,wasm-demo}` composition roots, named plan tests, and static `site`.

**Owner.** Relayer and claim-verifier operators with the project lead and daemon implementer.

**Unblocks.** Downstream empirical calibration composition root; Isolated full-stack E2E scenario runner and observability reconciliation; Transaction flow proof on the Base mainnet pilot.

### Downstream empirical calibration composition root

**Purpose.** Drive async multi-plan calibration sweeps across classical and post-quantum concrete suites and deployed `Base` Sepolia strictly downstream of all application packages and plans, complementing per-folder `bench.rs` microbenchmarks to capture live gas/timings, confirm piece-group defaults, and emit deterministic JSON release evidence (`CD-07`, `AS-21`).

**Scope.** Composition-root cluster `apps/calibration` (`publish = false`, excluded from end-user `cargo-dist` and Tauri installers, owning zero parallel transforms and zero `CR-*` application requirements) in [shells-services-and-release.md](./dependency-map/shells-services-and-release.md).

**Entry.** Shared installation coordinator and local daemon composition roots; Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration.

**Exit.** `CD-07` and `AS-21`: capsule, envelope, PoP, and proof byte sizes, workspace instrumentation timings across classical and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve`) suites, live `Base` Sepolia gas, and `16 KiB` (classical) / `4 MiB` (post-quantum) piece-group defaults recorded in deterministic JSON release-evidence reports.

**Deliverables.** Committed `apps/calibration` (`publish = false`) and JSON calibration release-evidence reports.

**Owner.** Cryptography implementer; project lead for configured default review.

**Unblocks.** External cryptographic and legal/export prerequisites closed; Isolated full-stack E2E scenario runner and observability reconciliation.

### Isolated full-stack E2E scenario runner and observability reconciliation

**Purpose.** Reconcile direct workspace instrumentation (`RO-03`–`RO-08`), automated secret scanning (`AS-20`), and reproducible multi-participant fault-injecting E2E scenarios (`XA-05`, `XA-07`) outside package checks ([e2e.md](../agents/standards/testing/scopes/e2e.md)).

**Scope.** Composition-root cluster `apps/harness-demo` (`publish = false`, excluded from end-user installers, owning zero application requirements) in [shells-services-and-release.md](./dependency-map/shells-services-and-release.md), spawning packaged daemons, shells, and services across `Anvil` / `Base` Sepolia, driving process/network/disk/reorg faults, `IC-05`/`IC-09` pre-fold refusal fixtures (`AS-17`), negative `R-27` (`X31`/`X33`) replay/rotation attempts, Day-1 `bytes64` `pq_key_commitment` & `ML-DSA-87` rotation-guard checks, `RO-04`/`RO-06`/`RO-07`/`RO-08` correlation/footprint/cold-start reconciliation, and automated secret scanning (`RO-03`, `AS-20`).

**Entry.** Onboarding TypeScript shells and desktop/CLI control surfaces; Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration; Downstream empirical calibration composition root.

**Exit.** `RO-03`–`RO-08`, `XA-03`–`XA-05`, `XA-07`, `AS-17`, and `AS-20`: zero secret hits across logs, traces, metrics, storage, or crash dumps, and `AS-01`–`AS-30` runnable unattended on clean ephemeral Windows, macOS, and Linux CI runners.

**Deliverables.** Committed `apps/harness-demo` (`publish = false`), secret-scanner gate, and clean-runner CI E2E workflow.

**Owner.** Test infrastructure and observability implementers.

**Unblocks.** Clean-machine acceptance run.

## Acceptance and release grouping

### External cryptographic and legal/export prerequisites closed

**Purpose.** Close the independent cryptographic, licensing, regulatory, and export-compliance prerequisites started alongside the upstream family-port grouping.

**Scope.** External cryptographic audit findings across classical (`Base`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`) suites tracked to typed dispositions; conformance license text adopted and content-terms populated (`LI-01`); legal review of transferable entitlements and sponsorship plus `AES-256`/lattice/pairing export-compliance confirmation across Windows, macOS, and Linux (`LI-02`); Apple, Authenticode, and Sigstore signing keys active under `XA-08` custody.

**Entry.** Downstream empirical calibration composition root.

**Exit.** `LI-01`, `LI-02`, and `XA-08` recorded with all external audit findings dispositioned in release evidence.

**Deliverables.** Signed release-evidence disposition records.

**Owner.** Project lead.

**Unblocks.** Transaction flow proof on the Base mainnet pilot; Dogfood baseline and signed release.

### Transaction flow proof on the Base mainnet pilot

**Purpose.** Prove nonzero primary issuance and secondary resale settlement strictly over the already-public open-source project dogfood package (`LC-03`, `S23`) without exposing confidential content on classical pairings.

**Scope.** `adapter-chain-base`'s private EVM Solidity suite deployed to `Base` mainnet; ChainTorrent's already-public open-source package published with mandatory initial `bytes64` `pqKeyCommitment` and priced trivially above gas under automated issuance policy (`LC-03`); a buyer funded in `Base`'s native payment asset acquires and resells (`RO-02`), asserting buyer decryption at the declared tier and seller `HARD` memory zeroization (`AS-15`), while confidential third-party paid catalogs remain strictly deferred until a post-quantum target chain is integrated.

**Entry.** Shared installation coordinator and local daemon composition roots; Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration; External cryptographic and legal/export prerequisites closed.

**Exit.** `LC-03` First Finder pricing and confidential `Base` pricing refused; `LC-05`, `CD-02`, `RO-02`, and `AS-15` verified end to end on `Base` mainnet.

**Stop criterion.** No priced deployment proceeds before external cryptographic review and `LI-01`/`LI-02` legal/export closure.

**Deliverables.** `Base` mainnet deployment and settlement evidence records.

**Owner.** Project lead with the contract implementer and relayer operator.

**Unblocks.** Clean-machine acceptance run.

### Clean-machine acceptance run

**Purpose.** Prove the full Completion Boundary on clean Windows, macOS, and Linux machines with zero test-only bypasses.

**Scope.** Execution of all thirty acceptance scenarios (`AS-01`–`AS-30`, including `SI-20` cache-only `AS-30` and `XA-11` `0x11ED`/`0x11EC` TLS + pinned `ML-DSA-87` probes) through packaged applications on clean ephemeral Windows, macOS, and Linux machines (`XA-05`), driven by `apps/harness-demo`, with `RO-03`–`RO-08` metrics reconciled and instrumentation scanned for secrets (`AS-20`).

**Entry.** Demonstrable dogfood milestone: an install resolves against the swarm; Onboarding TypeScript shells and desktop/CLI control surfaces; Isolated full-stack E2E scenario runner and observability reconciliation; External cryptographic and legal/export prerequisites closed; Transaction flow proof on the Base mainnet pilot.

**Exit.** All `AS-01`–`AS-30` scenarios pass, every guardrail holds, and full requirement-to-proof reconciliation (`SI`, `IC`, `ST`, `PR`, `EC`, `FF`, `SW`, `LC`, `IW`, `CR`, `CD`, `PC`, `LI`, `RO`, `XA`) is complete.

**Stop criterion.** Any guardrail breach blocks release and cannot be waived by adjusting a target.

**Deliverables.** Clean-machine acceptance and requirement-to-proof reconciliation record.

**Owner.** Project lead.

**Unblocks.** Dogfood baseline and signed release.

### Dogfood baseline and signed release

**Purpose.** Publish signed cross-platform artifacts, record the production dogfood baseline, and open the adopting-developer release.

**Scope.** Recording the production dogfood baseline (north-star `CT-MERKLE-512-4K-V1` CAS reuse, install wall-clock, authorization fraction, state-read latency, `bench.rs` and `apps/calibration` baselines, `16 KiB` classical and `4 MiB` PQ piece-group defaults, `IC-09` compatibility statement, and `XA-09` threat-model statement), publishing signed `cargo-dist` and Tauri binaries (excluding `publish = false` `apps/{calibration,harness-demo}`), `shells/vscode-extension`, `shells/npm-bootstrap` (`npx chaintorrent`), and `site` + `apps/wasm-demo`.

**Entry.** Clean-machine acceptance run; External cryptographic and legal/export prerequisites closed; Transaction flow proof on the Base mainnet pilot.

**Exit.** Complete release evidence meeting [MVP Application Requirements](../research/MVP%20Application%20Requirements.md)'s Completion Boundary across all supported platforms.

**Deliverables.** Signed public release and complete release-evidence archive.

**Owner.** Project lead.

**Unblocks.** Adopting developer population and V2+ post-quantum target-chain scoping.

# Iteration Semantics

**Resolution decays deliberately and refines in place (`refine` → `frame` → `plan` → `generate` → `validate`).** Source-unit milestones carry complete `<package>/<folder>` paths now and enter `frame` directly once `orchestrate`'s walk reports every folder of their `Entry` milestones done. Downstream cluster milestones stay at package-role cluster granularity until every folder of their `Entry` milestones is done, at which point `refine` expands their clusters in place into flat `<package>/<folder>` rows across [technical-requirements.md](technical-requirements.md), the peer subgroup files in [`./dependency-map/`](./dependency-map/README.md) (splitting any file crossing `< 450` lines or `< 40` nodes along an acyclic seam), [dependency-map.md](dependency-map.md), and that milestone's `Scope` here ([roles.md](../agents/process/roles.md)).

**Three-ring package anatomy & `@vN` revisions.** Each `*-port` package builds leaf-to-entry across flat node folders (`declaration` → `error` → `dyn`-compatible `port` → `acceptance` → `call` → `reconcile` where irreversible → `test-support` `port_substitute`); algebraic capabilities sit below concretes rather than as families; and each selectable `concrete-*` or `adapter-*` is its own thin package (`settings` [including zero-setting refusals] → `declaration` or `service_declaration` → `error` → `concrete` or `adapter`) imported solely by composition roots ([boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md)). Obligation amendments on built folders version affected tags (`REQ-ID@vN`, `BRANCH-ID@vN`) in module documentation for `revise` without prose change logs ([workplan-structure.md](../agents/standards/structure/workplan-structure.md)).

**Compile-time dependencies alone order milestones.** Live network deployments, scheduled `orchestrate` live port-verification runs, per-folder `bench.rs` baselines, and `apps/calibration` sweeps run in [dependency-map.md](dependency-map.md) `# Runtime sequence` and never invert producer-before-consumer build order.

**Planning commits, single-folder node commits, & full restatement.** Validated planning batches close in **planning commits**, and each `validate`-approved built node folder closes in a single-folder **node commit** (or **coupled revision commit** for a released `@vN` signature correction); discoveries revise planning documents and affected milestone scopes in place as complete, dispositioned restatements rather than deltas ([scope.md](../agents/process/turn/scope.md)).

**Stop criteria and dependency-driven parallelism.** Stop criteria halt progression at the upstream cryptographic-concrete velocity/funding gate, `External cryptographic and legal/export prerequisites closed` / `Transaction flow proof on the Base mainnet pilot`, and `Clean-machine acceptance run`; independent milestones execute in parallel strictly along acyclic dependency edges.

# Features Context

Every feature in [feature-spec.md](feature-spec.md) maps cleanly onto the milestones above:
- *Cryptographic primitives, delivery proofs, & empirical calibration (`CR-01`–`CR-11`, `CD-07`):* `Foundation, shared products, and algebraic capabilities` (`bench.rs`), `Cryptographic and delivery family ports`, `Primary` and `Remaining` cryptographic/cipher/delivery concrete milestones (`bench.rs`), and `Downstream empirical calibration composition root` (`apps/calibration`).
- *Family-port composition, DAG fold (`SI-10`, `IC-05`, `IC-09`, `CD-08`), & settings (`ST-01`–`ST-08`):* `Multi-family protocol products`, upstream `*-port` `acceptance` folders, `Pre-fold DAG orchestrator and unified settings catalogue`, `Shared installation coordinator and local daemon composition roots`, and `Onboarding TypeScript shells and desktop/CLI control surfaces`.
- *Entitlement ledger & settlement (`LC-01`–`LC-13`):* `Cryptographic and delivery family ports` (`chain-forms-port`), `Ledger, storage, and swarm family ports` (`chain-port/quorum_view`), `Host, CAS, custody, settlement, and application-stage family ports` (`payment-port`, `submission-port`), `Public-plaintext Base chain adapter and header-sidecar concrete` (`adapter-chain-base`), and `Custody, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations`.
- *Swarm, discovery, & seed hosting (`SW-01`–`SW-08`):* `Ledger, storage, and swarm family ports`, `Swarm transport, peer discovery, storage, and seed-host adapters`, and `Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration`.
- *Package serving, CAS, encrypted consumption, First Finder, credential delivery, & identity/custody:* their upstream `*-port` milestones, `Host, IPC, CAS, package-host, and upstream ingest adapters`, `Custody, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations`, `Application plan-stage concretes`, and `Shared installation coordinator and local daemon composition roots`.
- *Self-installing onboarding, relaying, publishing/claims, direct instrumentation, isolated E2E, & transaction proof:* their named milestones in `Onboarding shells, off-read-path services, and downstream calibration/E2E` and `Acceptance and release` (with V2 deferred items consuming zero MVP milestones).

# Feasibility Insights

From [technical-feasibility.md](technical-feasibility.md): classical and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`, `cSHAKE256-512` + `KMAC256` `Keccak-f[1600]`, `CT-MERKLE-512-4K-V1`) suites are proved, Core-SVP BKZ sized (`E93`), and confirmed within `< 5.1%` (`E94`), while launching the `$0.00` public-plaintext `Base` deployment (`adapter-chain-base`) with Day-1 `bytes64` `pqKeyCommitment` anchors and deferring custom post-quantum target-chain VM work to V2+ eliminates external chain blockers from initial delivery. Initial upstream foundation, family-port, and cryptographic-concrete node-folder completions calibrate engineering velocity against the funding gate, `protocol-products` seeded form builders and shrinking malformed-encoding generators enforce bit-for-bit verifier parity across `adapter-chain-base` and `concrete-proof-*`, and external cryptographic plus `LI-01`/`LI-02` legal/export reviews start alongside the upstream family-port grouping.

# Non-Functional Alignment

Security (`NF-S01`–`NF-S21`), performance (`NF-P01`–`NF-P11`), reliability (`NF-R01`–`NF-R12`), scalability (`NF-SC01`–`NF-SC09`), maintainability (`NF-M01`–`NF-M12`), compliance (`NF-C01`–`NF-C10`), and usability (`NF-U01`–`NF-U08`) from [non-functional-requirements.md](non-functional-requirements.md) are proven inside their owning milestones.
Added non-functional controls land as follows: `XA-01` boundary narrowing (`canonical-codec`, `protocol-products`, `adapter-ipc-*`, `adapter-package-host-npm`, `plan-orchestrator/plan_intake`), `XA-08` artifact-key custody (`Workspace bootstrap`, `Host adapters`, & `apps/installer`), `XA-09` supply-chain controls (`Host adapters` `adapter-ipc-*` & `apps/daemon`), `XA-10` bounded backoff (`clock-port`, `adapter-chain-base`, & `adapter-transport-rqbit`), and `XA-11` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87` (`adapter-chain-base`, `apps/{relayer,claim-verifier,seed-host}`, & `Clean-machine acceptance run`).
`IC-09` compatibility statements land in `protocol-products/compatibility_suite`, `plan-orchestrator/fold`, & `Release`, `IC-10` accessibility in `shells/vscode-extension` & `apps/desktop`, `RO-07`/`RO-08` footprint and cold-start in `apps/daemon` & `apps/harness-demo`, `SI-20` disclosures and cache-only mode in `concrete-install-stage`, `concrete-resolution-stage`, & `apps/{installer,daemon}`, and `LI-01`/`LI-02` in `External cryptographic and legal/export prerequisites closed`.

# Architecture Summary

One canonical ciphertext plus one sidecar per live parameter set per deployment, universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root` identity decoupled from per-deployment `commitment_scheme_id`, bearer entitlements on `$0.00` public-plaintext `Base` with mandatory initial `bytes64` `pqKeyCommitment` anchors ready for V2+ post-quantum target-chain integration, settlement-verified native credential delivery, local 2-of-3 quorum per-attempt authorization, and a hedged loopback npm package host ending in first-run independence with zero read-path services ([system-architecture.md](system-architecture.md)).

# Services

Single-instance `apps/daemon`, `XA-11` `apps/relayer`, `XA-11` `CT-CLAIM-VOUCHER-V1` `apps/claim-verifier`, `SW-08` `apps/seed-host` and static `site` (`apps/wasm-demo`), and unshipped downstream `apps/calibration` and `apps/harness-demo` (`publish = false`), each assigned to its milestone above and bounded off the read path ([system-architecture.md](system-architecture.md)).

# Components

Three inward-pointing package rings (`boundary-wrappers` + `protocol-products` + algebraic capabilities + `dyn`-compatible `*-port` packages; separate thin `concrete-*` and `adapter-*` packages including private `adapter-chain-base` Solidity suite; `plan-orchestrator`, `settings-catalogue`, `apps/*`, `shells/*`, and `site`) mapped from [technical-requirements.md](technical-requirements.md) and [dependency-map.md](dependency-map.md) onto the milestones above.

# Dependency Resolution

`plan-orchestrator/plan_intake` identifier mapping and declaration-graph cycle check, per-member `settings` admissions (including zero-setting refusals on `adapter-entropy-os` and `concrete-chain-forms-evm`), static declarations plus read-only pre-fold `adapter-chain-base` `service_declaration` reads, and `plan-orchestrator/fold` slot-form, single-use single-consumer, crash-repetition, and `compensable`/`terminal`/`resumable` finality admission (`IC-05`, `IC-09`, `SI-10`) failing closed before deepest-inner-first construction or side effects, paired with active health probes (`SI-13`) and immutable constructor-injected `AdapterRegistry` bindings (`R-14`) on `Base`.

# Component Details

Subsystem ownership, trust boundaries, `tokio` concurrency, storage layouts, process/contract APIs, `bytes64` / `uint16` schemas, and the workspace file tree live in [system-architecture.md](system-architecture.md) and [technical-requirements.md](technical-requirements.md); this document adds only their milestone boundaries and entry/exit proofs.

# Integration Requirements

Every verification tier in [dependency-map.md](dependency-map.md) (`## Contract, Port & Plan Verification Boundaries`) and [system-architecture.md](system-architecture.md) (`# Integration Points`) is proven by the exit criteria of the milestones above (with zero stage-pair tests and zero `Mock` variants in production identifiers):
- *Product, algebraic, cryptographic, chain, & swarm tiers:* `protocol-products` form conformance in `Multi-family protocol products`; producer/consumer contract runners across cryptographic concretes; private EVM Solidity (`adapter-chain-base`) parity against `protocol-products` form generators; `KMAC256` sidecar wrap/unwrap and pre-decapsulation root checks in `concrete-sidecar-stage`; and data-only locator/peer-address discovery, `redb` transactions, and random Merkle custody challenges in `Swarm transport, peer discovery, storage, and seed-host adapters`.
- *Saga custody, daemon, shells, services, calibration, & E2E tiers:* monotonic `FencingToken` leases, `at-rest-cipher-port` single-use custody, data-only outcomes, reverse-topological saga compensation, and background completion in `OS and saga-custody` and `plan-orchestrator`; named plan tests in `apps/{installer,daemon,desktop,cli,relayer,claim-verifier,seed-host}`; TypeScript outer-boundary integration tests in `shells/*`; `CD-07`/`AS-21` sweeps in `apps/calibration`; and clean-machine `AS-01`–`AS-30` verification in `apps/harness-demo`.

# Migration Context

Five governed migration paths span the MVP lifecycle and prepare cleanly for V2+ post-quantum target-chain integration:
- **Store roots and settings (`ST-02`, `ST-03`, `IC-04`, `SI-17`).** Repointing any store root executes as a lease-fenced, compensable `plan-orchestrator` saga refusing coinciding roots; `settings-catalogue` schemas and signed application updates migrate atomically with reverse-topological rollback.
- **Custody and storage upgrades (`IW-02`, `XA-03`).** Version-headed custody blobs (`adapter-custody-keyring`) migrate in place under `idempotency-store-port` lease custody, retiring the prior blob only after re-derived public keys match on-chain `(scheme_id, key_commitment: bytes64)`, `pq_key_commitment`, and envelope-key registrations; `storage-port` migrations preserve transactional tables across upgrades.
- **Parameter sets and compatibility statements (`LC-09`, `IC-09`).** Cryptographic suites advance via sidecar addition (`concrete-claim-stage` / `concrete-publish-stage`) or successor deployments covering every live parameter set, preserving universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` identity and retiring a set only when zero live entitlements remain under it.
- **`librqbit` soft-fork overlay (`adapter-transport-rqbit`).** Rebased onto tagged upstream releases on `chaintorrent-overlay` until upstream hooks merge or a calendar-bounded hard-fork trigger fires ([product-requirements.md](product-requirements.md)).
- **Day-1 post-quantum ledger readiness on `Base` (`LC-01`, `LC-03`, `X33`).** Every public-plaintext `Base` identity, publisher, and `CT-CLAIM-VOUCHER-V1` record stores a mandatory initial `bytes64` `pqKeyCommitment` (`ML-DSA-87`, requiring a self-signed `ML-DSA-87` calldata signature on any rotation and conferring zero rotation or future migration authority on `secp256k1`) so V2+ post-quantum target-chain integration arrives behind `chain-port` and `chain-forms-port` without requiring pre-freeze action from offline holders.
