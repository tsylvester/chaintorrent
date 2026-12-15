<!-- Template: parenthesis_milestone_schema.md -->
# Index

The milestones for the ChainTorrent MVP and its post-quantum transition, spanning workspace foundation to clean-machine release across Stage-1 public-plaintext `Base` (with mandatory Day-1 `bytes64` `pq_key_commitment` anchors) and Stage-2 first-party `Chain_PQ` (`PCN-PHASED-CHAIN-ROLLOUT`).
Milestones and delivery groupings are addressed strictly by architectural and dependency role and never by ordinal; each names the exact upstream `Entry` milestone titles — whose folders must have committed module documentation before a cluster milestone enters `refine` (and be reported done by `orchestrate`'s walk where measured runtime evidence is consumed or before `implement` builds dependent folders; [roles.md](../agents/process/roles.md)) — and what it unblocks, predicating nothing on descendant planning or implementation files.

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

Sources: owner concept record [concept.md](concept.md) (including all four decisions in `Answers to Document Questions`, keeping [private-projects.md](features/private-projects.md) deferred outside this active MVP planning pass), [cryptography.md](../research/cryptography.md), [post-quantum-transition.md](../research/post-quantum-transition.md), [PQ Rederivation Summary Conclusion.md](<../research/PQ Rederivation Summary Conclusion.md>), [blockchain.md](../research/blockchain.md), and [license_model.md](../research/license_model.md).
Additional research and preservation sources: [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), [MVP Execution Trace](../research/MVP%20Execution%20Trace.md), [network-deferred-requirements.md](../research/network-deferred-requirements.md), and [application-deferred-requirements.md](../research/application-deferred-requirements.md).
Governed by [docs/agents/index.md](../agents/index.md) and [best-practices.md](../agents/standards/best-practices.md) (31 principle files across 9 groups): [workplan-structure.md](../agents/standards/structure/workplan-structure.md) ([commits.md](../agents/standards/structure/workplan-structure/commits.md), [plan-only.md](../agents/standards/structure/workplan-structure/plan-only.md), [walk.md](../agents/standards/structure/workplan-structure/walk.md), [executable-spec.md](../agents/standards/structure/workplan-structure/executable-spec.md), [element-files.md](../agents/standards/structure/workplan-structure/element-files.md)).
Structure and family governance: [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [boundaries.md](../agents/standards/structure/boundaries.md) ([placement.md](../agents/standards/structure/boundaries/placement.md)), and [families.md](../agents/standards/families.md) ([third-party-capabilities.md](../agents/standards/families/third-party-capabilities.md), [cohesive-traits.md](../agents/standards/families/cohesive-traits.md)).
Code, lifecycle, and DI governance: [composition.md](../agents/standards/code/composition.md), [dependency-injection.md](../agents/standards/code/dependency-injection.md) ([composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md), [least-authority.md](../agents/standards/code/dependency-injection/least-authority.md)), [types.md](../agents/standards/code/types.md), [guards.md](../agents/standards/code/guards.md), [errors-and-returns.md](../agents/standards/code/errors-and-returns.md), [orchestration.md](../agents/process/orchestration.md), [roles.md](../agents/process/roles.md), and [document-walk.md](../agents/standards/planning/planning-documents/document-walk.md).
Proof, observability, and verification governance: [debugging.md](../agents/process/proof/debugging.md), [instrumentation.md](../agents/standards/code/instrumentation.md), [linting-proof.md](../agents/process/proof/linting-proof.md), [terminal-policy.md](../agents/process/terminal-policy.md), [mocks.md](../agents/standards/testing/mocks.md), [tests.md](../agents/standards/testing/tests.md), [integration.md](../agents/standards/testing/scopes/integration.md), [fuzz.md](../agents/standards/testing/scopes/fuzz.md), and [e2e.md](../agents/standards/testing/scopes/e2e.md).
Synthesizes the settled upstream planning baseline: preserved [business-case.md](business-case.md), [business-case-critique.md](business-case-critique.md), and [business-case-revised.md](business-case-revised.md) (following current owner records, research conclusions, and governance standards wherever a preserved passage is superseded; [authoring.md](../agents/standards/planning/planning-documents/authoring.md)).
Validated earlier chain documents synthesized here: [feature-spec.md](feature-spec.md), [success-metrics.md](success-metrics.md), [technical-approach.md](technical-approach.md), [non-functional-requirements.md](non-functional-requirements.md), [risk-register.md](risk-register.md), [technical-feasibility.md](technical-feasibility.md), [product-requirements.md](product-requirements.md), [system-architecture.md](system-architecture.md), [tech-stack.md](tech-stack.md), [technical-requirements.md](technical-requirements.md), and [master-plan.md](master-plan.md).

# Executive Summary

The milestones, grouped by dependency role across the three-ring package graph ([technical-requirements.md](technical-requirements.md), [master-plan.md](master-plan.md)), carry the system from workspace bootstrap to verified clean-machine release across Stage-1 public-plaintext `Base` and Stage-2 first-party `Chain_PQ` (`PCN-PHASED-CHAIN-ROLLOUT`, [blockchain.md](../research/blockchain.md)).
The **foundation, shared products, and algebraic capabilities** grouping establishes Cargo + TypeScript lint/doc-check/zero-advisory lockfile (`NF-M13`)/fuzz/CI gates, early `XA-08` code-signing enrollment and pre-work `0x02`/`0x04`/`0x05` `QRVM` utility-precompile disposition, shared-product `boundary-wrappers` (`secret_wrapper` privately using `zeroize` + `tiny-keccak`, `single_use_wrapper`, `idempotency_primitives`), and fixed canonical-format `canonical-codec` (`field_frame`, `evm_abi` privately wrapping `alloy-primitives` + `alloy-sol-types` and excluded from workflow orchestrators; `+ fuzz`).
It then builds shared-product `protocol-products` (11 product folders with `proptest` `test-support` generators and `fuzz/fuzz_targets/<folder>.rs`; [fuzz.md](../agents/standards/testing/scopes/fuzz.md)) and plan-selectable algebraic capabilities `lattice-capability` (`bench.rs`) and `pairing-capability` / `hash-to-scalar-capability` (`cshake256_scalar` `bench.rs` and `keccak256_scalar` `bench.rs`) / `pairing-protocol-capability` strictly below concretes and adapters.

The **upstream family-port packages** grouping builds flat leaf-to-entry cohesive `dyn`-compatible `*-port` packages (`declaration` → `error` → `port` → `acceptance` → `call` → `reconcile` only where irreversible → `test-support` stateful `port_substitute` and contract runners; [cohesive-traits.md](../agents/standards/families/cohesive-traits.md)).
It spans all 13 injected OS/process/platform-boundary ports (`credential-store-port` and `firewall-port` included), concrete-independent byte-only `hashing-port` (zero `SHAKE256` pinning), cohesive `signature-port` across all 8 schemes, `chain-forms-port` (`evm` & `pq`), `chain-port` (`quorum_view` across `Base` & `Chain_PQ`), `discovery-port` (Layer-2 `seeder-map` `BS16` + `BS20`), `seed-host-port` (`SW-04`), separated cohesive non-irreversible `{pairing,sidecar,consumption}-stage-port`, CAS/package/ingest/custody/wallet/identity/payment/submission/claim ports, and write-path irreversible `{delivery,identity,first-finder,resolution,install,publish,claim}-stage-port`, while commissioning external cryptographic (`R-03`) and `LI-01`/`LI-02` legal/export reviews in parallel.

The **concrete and adapter implementation ring** grouping builds implementation tracks with zero production edges between sibling concretes or adapters and zero non-composition-root production importers (concrete and adapter test targets wiring their declared real inner concretes alongside service/OS `port_substitute`s): all 13 OS/process/platform-boundary adapters (`adapter-credential-store-*` and `adapter-firewall-*` included) and thin per-identifier cryptographic/cipher/chain-forms (`concrete-chain-forms-{evm,pq}`, all 8 `concrete-signature-*`, `concrete-kem-c12-mp-{cat5,cat3}`, `concrete-envelope-{mlwe-cat5,mlwe-cat3,ml-kem-1024,ml-kem-1024-p384}`, `concrete-proof-lnp22-ve-{cat5,cat3}`, `Alternative D`, and classical pairing) concretes (`bench.rs`, calibrating velocity against the `R-04` funding stop criterion), alongside swarm and storage adapters (`adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-discovery-*`, `adapter-seed-host-*`).
In parallel, the chain, host, custody, settlement, and stage track builds Stage-1 `adapter-chain-base` (privately owning EVM Solidity `contracts/evm` on `$0.00` public-plaintext `Base` + public dogfood `LC-03`/`S23` with mandatory Day-1 `bytes64` `pq_key_commitment` & `ML-DSA-87` rotation guard `X33`) and Stage-2 `adapter-chain-pq` (privately owning `Hyperion` PQ Solidity `contracts/pq` + `< 4 KiB` `ct_getProof`/`receipts_root_64B` transport + `HARD` `B_freeze` snapshot importer `LC09`/`S43`/`BS26`/`R11`/`R13`).
`adapter-chain-pq` targets first-party `Chain_PQ` (`theQRL/go-qrl` 512-bit `QRVM` + single-slot `CometBFT` `ABCI 2.0` Era-1 PoA `N >= 21` `< 1/3`, gating confidential paid catalogs `LC-03`/`S23` while keeping [private-projects.md](features/private-projects.md) deferred), alongside `concrete-sidecar-stage` (`bench.rs`), `adapter-custody-keyring` (`IW-04`/`IW-05`) + separated `concrete-q17g-pairing-stage`, settlement/wallet adapters (`BS32`), separated read-path `concrete-consumption-stage`, and write-path `concrete-{delivery,identity,first-finder,resolution,install,publish,claim}-stage`.

The **orchestrator and core installer/daemon composition** grouping builds `plan-orchestrator` (`error`, `plan_intake`, `declaration_graph`, `fold`, `saga_runner`, `completer`) and `settings-catalogue` (all 6 `ST-02` store roots, `ST-07` reinstall overrides, durable `consent_trace` + reserved unavailable `account-link`) over shared products and `*-port` packages alone, followed by `apps/installer`, `apps/daemon` (5-phase startup + reverse-order drain-to-deadline teardown flushing instrumentation last `NF-R13`, active `RO-07` upload/CPU limits, `SI-20` `PCN-CACHE-ONLY-MODE`, strict 5-stage hedged `PR-03`, named plan tests), and the demonstrable dogfood swarm-outage checkpoint (`AS-29`).
The **onboarding shells, off-read-path services, and downstream calibration/E2E** grouping builds TypeScript `shells/{vscode-extension,npm-bootstrap}` (`[folder].ts` + `[folder].fuzz.ts`), `apps/{desktop,cli,relayer,claim-verifier,seed-host,wasm-demo}` (`SW-08` zero client dep on `apps/seed-host`; zero read-path network/chain/swarm access in `apps/wasm-demo`) + static `site`, and unshipped downstream `apps/calibration` (`apps/harness-crypto`, `CD-07`, `AS-21`, `Q15`) and `apps/harness-demo` (`XA-05`, `XA-07`, `AS-17`, `AS-20`, `Chain_PQ` `B_freeze`) (`publish = false`).
The **acceptance and release** grouping closes all 7 scheduled open-gate prerequisites, executes Transaction Flow Proof on the `Base` mainnet pilot (`AS-15`) and `Chain_PQ` `B_freeze` migration rehearsal, passes `AS-01`–`AS-30` on clean machines, records the dogfood baseline, and releases.

Each milestone states its purpose, exact `Scope` (`<package>/<folder>` paths for source-unit milestones; package-role cluster names for cluster milestones awaiting `refine`), `Entry` milestones, `Exit` proof by requirement and scenario identifier, deliverables, owner role, and what it unblocks.

# Pipeline Context

This document segments the system defined by [concept.md](concept.md), [product-requirements.md](product-requirements.md), [system-architecture.md](system-architecture.md), [tech-stack.md](tech-stack.md), [technical-requirements.md](technical-requirements.md), and [master-plan.md](master-plan.md) into provable milestones consumed directly by the orchestrated roles in [roles.md](../agents/process/roles.md).

Four repository governance rules ([docs/agents](../agents/index.md), [best-practices.md](../agents/standards/best-practices.md)) bind every milestone:
- **Owner document commits vs. exclusive `orchestrate` build commits ([document-walk.md](../agents/standards/planning/planning-documents/document-walk.md), [commits.md](../agents/standards/structure/workplan-structure/commits.md)).** Validated chain documents await the owner's document commit (`orchestrate-planning` makes zero commits, and only the owner crosses the line between planning and building).
  During build execution, `orchestrate` — and **no other agent** — commits each validated and check-clean unit across **frame**, **plan**, **planning-document**, **documentation**, single-folder **node**, and **coupled revision** commits once package format, lint, type-check, documentation, dependency-advisory, and test checks pass in its worktree with zero errors and zero warnings.
- **Relational addressing, stateless walk, & three distinct plan-only states ([plan-only.md](../agents/standards/structure/workplan-structure/plan-only.md), [walk.md](../agents/standards/structure/workplan-structure/walk.md), [executable-spec.md](../agents/standards/structure/workplan-structure/executable-spec.md)).** Milestones and groupings are addressed strictly by dependency role, never by ordinal, with zero markdown status checkboxes.
  `orchestrate`'s stateless walk distinguishes `frame`-committed **plan-only packages** (build manifest + package root doc + workspace registration, awaiting `plan`), `plan`-committed ***declared* plan-only folders** (package root declarations + folder module roots holding module-path cross-references only + plan-only `bench.rs` / `[folder].bench.ts` entries, awaiting `generate`), and `generate`-committed ***documented* plan-only folders** (committed in a **documentation commit** after `validate`, holding cross-references, non-empty `Requirements:` tags, declarative rationale, and — **only where the folder holds a function** — a function branch contract, with none on type- or interface-only folders, awaiting `implement`).
- **Flat node-folder source units & `refine`/`frame`/`plan` handoff ([boundaries.md](../agents/standards/structure/boundaries.md), [element-files.md](../agents/standards/structure/workplan-structure/element-files.md)).** Every source unit is one flat child node folder (`<package>/<folder>`) directly beneath `src/lib.rs` in Rust (`mod.rs` carrying `//!`) or `src/` in TypeScript (`[folder].ts` carrying `/** @module */` executable spec and implementation, explicit subpath `exports`), with zero nested folders, zero `provides`/`index` barrels, and zero root re-exports.
  Milestones mapped at `<package>/<folder>` granularity enter `frame` → `plan` → `generate` → `validate` directly once any cluster `Entry` milestone is refined (`generate` running once cross-referenced folders have committed module documentation, and `implement` once cross-referenced folders are reported done by the walk); cluster milestones enter `refine` (closing in a **planning-document commit** and routing to `frame`) once every folder of their `Entry` milestones has committed module documentation, and, where the milestone consumes measured runtime evidence, every folder producing that evidence is done ([roles.md](../agents/process/roles.md)).
- **Intra-folder test-first order, coverage-guided fuzzing, & single-folder node commits ([tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [fuzz.md](../agents/standards/testing/scopes/fuzz.md), [commits.md](../agents/standards/structure/workplan-structure/commits.md)).** Each documented plan-only folder is built by `implement` in dependency order (`interface` [preceded by `[folder].interface.test.ts` in TypeScript] → `builders` → `tests` → `conformance checks/guards & implementation`, plus `fuzz/fuzz_targets/<folder>.rs` or `[folder].fuzz.ts` on untrusted intake) without touching any other folder, passes `orchestrate` checks/tests and `validate`, and closes in a single-folder **node commit** (or **coupled revision commit** across built folders for a released `@vN` signature correction).

# Selection Criteria

A milestone is drawn where all of the following hold:

- **It ends at a provable boundary.** Its exit cites requirement rows and acceptance scenarios proven through derangement-probed `Covers:` unit tests/doctests, coverage-guided fuzz targets (`fuzz/fuzz_targets/<folder>.rs`, `[folder].fuzz.ts`), zero-advisory lockfile checks (`NF-M13`), and the applicable composable contract, port, plan, outer-boundary, or isolated E2E verification tier ([tests.md](../agents/standards/testing/tests.md), [fuzz.md](../agents/standards/testing/scopes/fuzz.md), [integration.md](../agents/standards/testing/scopes/integration.md), [e2e.md](../agents/standards/testing/scopes/e2e.md)).
- **Its `Entry` preconditions govern `refine`, `frame`, `generate`, and `implement` without blocking plan-only framing.** Source-unit milestones enter `frame` → `plan` once any cluster `Entry` milestone is refined (`generate` running once cross-referenced folders have committed module documentation, and `implement` once cross-referenced dependency folders are reported done by `orchestrate`'s walk); cluster milestones enter `refine` → `frame` once every folder of every named `Entry` milestone has committed module documentation (and every folder producing consumed runtime evidence is done; [roles.md](../agents/process/roles.md)).
- **Its `Entry` conditions are compile-time and authoring dependencies alone.** Live network deployments, scheduled `orchestrate` live port-verification runs, coverage-guided fuzz campaigns, per-folder `bench.rs` baselines, and `apps/calibration` (`apps/harness-crypto`) sweeps follow the runtime sequence in [system-architecture.md](system-architecture.md) and [technical-requirements.md](technical-requirements.md) and order zero source-unit milestones (`apps/calibration` and `apps/harness-demo` stand strictly downstream of every application port, concrete, adapter, and plan they drive).
- **It partitions the three-ring package and flat node-folder baseline cleanly.** Every `<package>/<folder>` source-unit row and every package-role cluster in [technical-requirements.md](technical-requirements.md) (`# Proposed File Tree`) and [master-plan.md](master-plan.md) (`# Component Mapping`) belongs to its owning milestone's `Scope` with zero straddling and zero unmapped dependencies.
- **Code-authoring vs. execution-only closure.** Code-authoring milestones close when every folder in `Scope` is committed in its `orchestrate` node (or coupled revision) commit, `validate`-approved, check/doc/advisory/test-clean, and `Covers:`-matched; execution-only milestones (`Demonstrable dogfood milestone` and the `Acceptance and release` gates) close on their recorded release-evidence artifacts.
- **Stop criteria sit where first evaluable.** Velocity/funding calibration (`R-04`) across initial foundation, family-port, and primary cryptographic-concrete completions (covering 3-OS packaging and `Chain_PQ` runtime breadth), pre-work `0x02`/`0x04`/`0x05` `QRVM` utility-precompile disposition before `adapter-chain-pq` / `contracts/pq` freeze, `IW-05` fresh-profile `root` custody recovery UX selection before `adapter-custody-keyring` recovery authoring, external cryptographic (`R-03`) and `LI-01`/`LI-02` legal/export closure before priced deployment, `Q15` vector-fee calibration before `Chain_PQ` mainnet parameter freeze, and guardrail enforcement at `Clean-machine acceptance run` each carry explicit halt rules.
- **One owner role.** Owner roles match [product-requirements.md](product-requirements.md) and [success-metrics.md](success-metrics.md).
- **Strict three-ring package isolation ([placement.md](../agents/standards/structure/boundaries/placement.md), [families.md](../agents/standards/families.md)).** Shared-product `boundary-wrappers` (admitted across all rings) and `protocol-products`, fixed canonical-format `canonical-codec` (consumed by `protocol-products`, `*-port`, concretes, and adapters, and **excluded** from workflow orchestrators), and plan-selectable algebraic capabilities (strictly below concretes/adapters) precede cohesive `dyn`-compatible 3-arity `*-port` packages (`<Family>Error` with `<Family>Disposition` + opaque source + single-use move recovery, `acceptance`, `call`, `reconcile`, `port_substitute`); each selectable `concrete-*` or `adapter-*` is its own thin package with zero production edges to sibling concretes or adapters, imported in production code solely by composition roots (and in concrete/adapter `[dev-dependencies]` test targets only when wiring declared inner in-process concretes).

# Shared Infrastructure

Built once in foundational or upstream producer milestones and consumed downstream:

| Infrastructure | Provides | Built in |
| --- | --- | --- |
| Three-ring workspace, lint/doc, & lockfile-advisory gates | Root `Cargo.toml` (`[patch.crates-io]` `librqbit` overlay on `chaintorrent-overlay`), `rust-toolchain.toml`, `clippy.toml`, `deny.toml`, TypeScript flat-folder configs (`[folder].ts` carrying `/** @module */`); workspace lints forbidding `unsafe_code` & `clippy::as_conversions` across **all** files (`mock.rs`, tests, `bench.rs` included) and denying production panics; `cargo doc --no-deps --document-private-items --all-features` & `typedoc` / `deno doc --lint` (CLI flag allowances only while plan-only folders exist); `cargo-deny`, `cargo-audit`, & `npm audit` / `pnpm audit` (`NF-M13`) | Workspace, lint/doc-check, and CI bootstrap |
| Ephemeral 3-OS CI & coverage-guided fuzzing | `.github/workflows/*` across Windows, macOS, and Linux running Rust & TypeScript type/lint/doc/test & zero-advisory lockfile checks (`NF-M13`), private `adapter-chain-base` Foundry (`contracts/evm`) & `adapter-chain-pq` `Hyperion`/Yul-IR (`contracts/pq`) checks, `cargo-fuzz` (`fuzz/fuzz_targets/<folder>.rs`) & TypeScript `[folder].fuzz.ts` targets seeded from malformed-encoding generators with shrinking and unit-test regression replay ([fuzz.md](../agents/standards/testing/scopes/fuzz.md)), `IC-10` accessibility audits, and isolated E2E | Workspace bootstrap & owning adapter/shell milestones |
| Shared-product boundary wrappers & fixed canonical codecs | Shared-product `boundary-wrappers` (`secret_wrapper` privately using `zeroize` + `tiny-keccak` and rendering only closed form descriptors, `!Clone` `single_use_wrapper`, `idempotency_primitives`, admitted across all rings) and fixed canonical-format `canonical-codec` (`field_frame`, `evm_abi` privately wrapping `alloy-primitives` + `alloy-sol-types` with zero plan-selected implementations & zero leaked vendor types, **excluded** from workflow orchestrators; `+ fuzz`) | Boundary wrappers and canonical codecs |
| Protocol boundary products, form generators, & fuzz targets | Shared-product `protocol-products` (11 flat node folders covering `FF-04` `deployment_id`, `O(1)` `CapsuleProduct` `R01`, `0x09` `T1`/Schnorr/dual PoP, `Base` EIP-712 & `Chain_PQ` `chainpq:<chain_id>` `BS32` `SignedIntentProduct`, `CT-CLAIM-VOUCHER-V1`, `compatibility_suite`) with closed form descriptors, additive-versioned private encodings, encoders, receipt decoders, `proptest` `test-support` form builders + shrinking malformed-encoding generators, and `fuzz/fuzz_targets/<folder>.rs` | Multi-family protocol products |
| All 13 injected OS, saga-custody, & platform-boundary ports | `{entropy,clock,filesystem,lifecycle,credential-store,firewall,idempotency-store,storage,at-rest-cipher,operator-escalation,platform-paths,artifact-verifier,ipc}-port` + holder-scoped least-authority handles, stateful `port_substitute`s, and `adapter-{entropy,clock,filesystem}-os`, `adapter-lifecycle-*`, `adapter-credential-store-*`, `adapter-firewall-*`, `adapter-{idempotency-store,storage}-redb`, `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc`, `adapter-{platform-paths,artifact-verifier,ipc}-*` | Upstream family-port & concrete/adapter milestones |
| Concrete-independent hashing, KDF, & algebraic capabilities | Concrete-independent byte-only `hashing-port` (zero `SHAKE256` pinning; `concrete-hashing-ct-merkle` `CT-MERKLE-512-4K-V1` & classical `concrete-hashing-blake3-bao`), `kdf-port` (`concrete-kdf-kmac256` & `concrete-kdf-blake3-keyed`), and plan-selectable algebraic capabilities strictly below concretes/adapters: `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability` (`scalar_hash_trait`, **both** `cshake256_scalar` `bench.rs` & `keccak256_scalar` `bench.rs`), and `pairing-protocol-capability` | Algebraic-capability, cryptographic-port, & concrete milestones |
| Direct workspace instrumentation & orderly teardown | `tracing` spans and secret-free `RO-03`–`RO-08` metrics emitted directly in every Rust and TypeScript module (`secret_wrapper` rendering only closed form descriptors; zero `telemetry` wrapper family) with collector configured at `apps/*` roots and flushed last on reverse-order drain-to-deadline teardown (`NF-R13`, [instrumentation.md](../agents/standards/code/instrumentation.md)) | Workspace bootstrap & composition-root milestones |
| Private `Base` & `Chain_PQ` counterparts & 3-mode verification | Stage-1 `adapter-chain-base` private EVM Solidity Foundry `contracts/evm` (`Anvil`, `Base` Sepolia) and Stage-2 `adapter-chain-pq` private `Hyperion` PQ Solidity `contracts/pq` + `Chain_PQ` (`go-qrl` 512-bit `QRVM` + `CometBFT` `ABCI 2.0`) + `B_freeze` importer (`LC09`, `S43`, `BS26`, `R11`, `R13`), verified against `protocol-products` generators, deterministic fixtures, and scheduled `orchestrate` live port verification | `chain-port` & Stage-1/Stage-2 chain-adapter milestones |
| Code signing (`XA-08`, `S30`) & `0-RTT`-rejecting `XA-11` TLS 1.3 | Apple Developer ID + notarization, Microsoft Authenticode, and Sigstore `cosign` enrolled at bootstrap (`artifact-verifier-port`); `rustls` (`aws-lc-rs`) `0-RTT`-rejecting `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 (`FIPS 203` §7.2 `ek` check) + pinned pure `ML-DSA-87` on project endpoints | Workspace bootstrap, host adapters, & service composition roots |
| In-package `bench.rs`, `apps/calibration`, & `apps/harness-demo` | Per-folder external `harness = false` `bench.rs` microbenchmarks (`dev-dependencies` only, zero `mod bench;`, `E93`), unshipped downstream `apps/calibration` (`apps/harness-crypto`, `CD-07`, `AS-21`, `Q15`), and unshipped isolated `apps/harness-demo` (`AS-01`–`AS-30`, `XA-05`, `XA-07`, `Chain_PQ` `B_freeze`) (`publish = false`, zero owned application requirements) | Benchmarked folders & downstream calibration/E2E milestones |

# Milestones

Within each delivery grouping, milestones are listed in dependency order; where two milestones are independent along acyclic edges, their `Entry` lines state so explicitly.

## Foundation, shared products, and algebraic capabilities grouping

Mapped completely at flat `<package>/<folder>` source-unit resolution in [technical-requirements.md](technical-requirements.md) (`# Proposed File Tree`) with zero process-boundary dependencies.

### Workspace, lint/doc-check, and CI bootstrap

**Purpose.** Establish the root Cargo and TypeScript workspace manifests, strict lint, private+public documentation, zero-advisory lockfile, and coverage-guided fuzz gates, ephemeral 3-OS CI, early code-signing enrollments, and pre-work `QRVM` utility-precompile disposition before `frame` registers plan-only packages.

**Scope.** Workspace foundation prerequisites (containing zero `<package>/<folder>` source units; `frame` registers each plan-only package into the root workspace manifest as subsequent milestones open):
- Virtual `Cargo.toml` (`packages/*`, `apps/*`, workspace lint table forbidding `unsafe_code` and `clippy::as_conversions` across all files and denying `unwrap_used`, `expect_used`, and `panic` in production code, plus `[patch.crates-io]` `librqbit` overlay on `https://github.com/tsylvester/rqbit` branch `chaintorrent-overlay`), `rust-toolchain.toml`, `clippy.toml`, `deny.toml` (`LI-01`), TypeScript workspace configuration (`shells/*`, flat node folders with `[folder].ts` carrying `/** @module */` executable spec + implementation, `[folder].fuzz.ts`, explicit subpath `exports`, zero barrels; [element-files.md](../agents/standards/structure/workplan-structure/element-files.md)), and `.gitignore`.
- Ephemeral Windows, macOS, and Linux `.github/workflows/*` executing `cargo fmt --check`, `cargo check --all-targets --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo doc --no-deps --document-private-items --all-features`, Rust/TypeScript tests, `tsc --noEmit`, `eslint`, `typedoc` / `deno doc --lint`, zero-advisory lockfile checks (`cargo-deny`, `cargo-audit`, and `npm audit` / `pnpm audit` `NF-M13`), and coverage-guided fuzz harnesses (`cargo-fuzz` `fuzz/fuzz_targets/<folder>.rs` and TypeScript `[folder].fuzz.ts` seeded from malformed-encoding generators with shrinking and persisted unit-test regression replay; [fuzz.md](../agents/standards/testing/scopes/fuzz.md)).
- Parallel initiation of Apple Developer ID, Microsoft Authenticode, and Sigstore `cosign` enrollments (`XA-08`) and the pre-work disposition gate for inherited native `Chain_PQ` `QRVM` utility precompiles (`0x02` `sha256`, `0x04` `identity`, `0x05` `modexp`, distinct from `0x01` and `0x07` disabled from genesis `LC01`/`BS27`/`BS29`; [blockchain.md, Open Problems](../research/blockchain.md#open-problems)).

**Entry.** None.

**Exit.** Workspace passes `cargo fmt --check`, `cargo check --all-targets --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo doc --no-deps --document-private-items --all-features`, `cargo-deny`, `cargo-audit`, and TypeScript lint/doc/`npm audit` (`pnpm audit`) checks across Windows, macOS, and Linux (`XA-07`, `NF-M01`–`NF-M13`, `LI-01`), `XA-08` signing enrollments are filed, and the pre-work `0x02`/`0x04`/`0x05` `QRVM` disposition gate is opened.

**Deliverables.** Root Cargo and TypeScript workspace manifests, lint/lockfile-advisory/fuzz CI configurations, `.github/workflows/*`, filed `XA-08` signing enrollments, and opened `0x02`/`0x04`/`0x05` `QRVM` disposition record.

**Owner.** Project lead with the platform implementer.

**Unblocks.** Boundary wrappers and canonical codecs, and every downstream milestone.

### Boundary wrappers and canonical codecs

**Purpose.** Build the upstream shared-product secret, single-use, and idempotency wrappers (`boundary-wrappers`) and fixed canonical-format field/EVM ABI codecs (`canonical-codec`) with zero upstream workspace package dependencies.

**Scope.** Source units:
- Shared-product `boundary-wrappers` (privately using `zeroize` + `tiny-keccak` with zero plan-selected implementations and zero leaked vendor types, admitted across products, `*-port`, workflow orchestrators, concretes, adapters, and composition roots; [placement.md](../agents/standards/structure/boundaries/placement.md)): `boundary-wrappers/secret_wrapper` (`zeroize`-on-drop, `tiny-keccak` keyed digest for idempotency `InputFingerprint` without raw-byte exposure, **form-descriptor-only** `Debug`/`Display` rendering, test-only `subtle` constant-time equality), `boundary-wrappers/single_use_wrapper` (`!Clone` move-only wrapper, borrow-only receipt decode, single `commit`, test-only constant-time equality), and `boundary-wrappers/idempotency_primitives` (`StageIdempotencyKey` carrying issue time, monotonic `FencingToken`, `InputFingerprint`, additive-versioned data-only outcome-record envelopes).
- Fixed canonical-format `canonical-codec` (zero plan-selected implementations and zero leaked vendor types, consumed by `protocol-products`, `*-port`, concretes, and adapters, and **excluded** from workflow orchestrators `plan-orchestrator` and `settings-catalogue`; `+ fuzz/fuzz_targets/{field_frame,evm_abi}.rs`): `canonical-codec/field_frame` (`FieldFrame` and `ICanonicalWordCodec` deterministic field-count/kind framing, 512-bit big-endian vs. little-endian boundary checks `BS33`, lowest-index refusals) and `canonical-codec/evm_abi` (32-byte word canonical EVM ABI privately wrapping pure-data `alloy-primitives` + `alloy-sol-types`: `FixedBytes20` as `bytes20`, two-word `bytes64`).

**Entry.** Workspace, lint/doc-check, and CI bootstrap.

**Exit.** `XA-01`, `CR-07`, `CD-08`, `FF-04`, `IW-04`, `XA-03`, `CR-03`, `CR-04`, `CR-09`, `LC-13`, and `BS33`: `secret_wrapper` renders solely its closed form descriptor and zeroizes on drop; `single_use_wrapper` enforces `!Clone` single commit; and `canonical-codec` round-trips 32-byte EVM and 512-bit `FieldFrame` encodings while refusing non-canonical padding and trailing bytes across unit tests and coverage-guided `fuzz/fuzz_targets/*` replay.

**Deliverables.** Committed `boundary-wrappers` and `canonical-codec` packages (with `canonical-codec/fuzz`).

**Owner.** Cryptography implementer.

**Unblocks.** Multi-family protocol products; Lattice algebraic capabilities; Pairing and scalar algebraic capabilities; OS and saga-custody family ports.

### Multi-family protocol products

**Purpose.** Define every multi-family shared boundary product (`protocol-products`) across 11 focused flat child node folders with closed bounded form descriptors, additive-versioned private canonical encodings, form encoders, receipt-decoder conformance checks, `proptest`-backed `test-support` form generators, and coverage-guided fuzz targets ([fuzz.md](../agents/standards/testing/scopes/fuzz.md)).

**Scope.** Source units (`+ fuzz/fuzz_targets/<folder>.rs` per untrusted receipt decoder):
- `protocol-products/deployment_identity` (registry-assigned non-reusable `deployment_id` `FF-04`, `PrincipalId`, `EntitlementId`, `IntervalIndex`, `SettlementTierIdentifier`, `PaymentAssetId`, `ContentTermsProduct` `LI-01`), `protocol-products/piece_geometry` (checked-overflow addressable extent `CR-01`), `protocol-products/merkle_commitment` (Option C1 `CT-MERKLE-512-4K-V1` `4 KiB`-leaf `Public`/`Keyed`/`Absent` and classical `BLAKE3`/`Bao` `1 KiB`-leaf forms refusing all-zero roots), `protocol-products/key_commitment` (`uint16` `SignatureSchemeId`, `bytes64` handshake/`pq_key_commitment`, RFC 8785 JCS `DidDocumentAnchor`, and `0-RTT`-rejecting `TlsProfileDescriptor` `XA-11`), and `protocol-products/swarm_locators` (magnet-sufficient `SwarmLocatorProduct` `BS20` and `CandidatePeerProduct`).
- `protocol-products/credential_forms` (`IdentityScope`, `AlgebraicCapabilityChoice`, parameter-set and credential/witness forms), `protocol-products/capsule_and_key_forms` (`O(1)` supply-independent `CapsuleProduct` `R01` and single-use/wrapped `PieceGroupKeyProduct`), and `protocol-products/envelope_and_pop_forms` (`EnvelopeAlgebraIdentifier`, `EnvelopePublicKeyProduct`, `0x09` `T1`/Schnorr/dual PoP, and `EnvelopeProduct`).
- `protocol-products/delivery_statements` (`VerifierForm`, `DeliveryStatementVersion`, `ChainedSchnorr`/`UnchainedLnp22`/`AlternativeDConjunctive` delivery statements and proofs), `protocol-products/intent_and_voucher_forms` (explicit-nonce `SignedIntentProduct` across Stage-1 `Base` EIP-712 and Stage-2 `Chain_PQ` `CAIP-2` `chainpq:<chain_id>` `BS32`, plus `CT-CLAIM-VOUCHER-V1` `ClaimVoucherProduct`), and `protocol-products/compatibility_suite` (immutable compatibility-statement and deployment hash-card forms).

**Entry.** Boundary wrappers and canonical codecs.

**Exit.** `XA-01`, `XA-11`, `IC-05`, `IC-09`, `FF-04`, `CR-01`, `CR-02`, `CR-04`, `CR-06`–`CR-09`, `CD-01`, `CD-02`, `CD-08`, `EC-02`, `SW-01`, `SW-02`, `SW-04`, `IW-03`, `IW-05`, `LC-04`, `LC-08`, `LC-10`, `LC-13`, `PC-03`, `LI-01`, `R01`, `BS20`, `BS32`, `S32`, `S42`, and `X33`: every instance emitted by every `test-support` seeded form builder passes its receipt-decoder conformance check, and every shrinking malformed-encoding and `fuzz/fuzz_targets/<folder>.rs` case fails with a typed value refusal (persisting minimal regression fixtures replayed by unit tests).

**Deliverables.** Committed `protocol-products` package, `test-support` form builders/malformed-encoding generators, and `fuzz/fuzz_targets/<folder>.rs` targets.

**Owner.** Cryptography implementer.

**Unblocks.** Lattice algebraic capabilities; Pairing and scalar algebraic capabilities; all upstream family-port milestones.

### Lattice algebraic capabilities

**Purpose.** Build the shared pure-Rust structured-lattice plan-selectable algebraic capability (`lattice-capability`) strictly below post-quantum and `Alternative D` concretes and `adapter-chain-pq` (forbidden to shared-product, `*-port`, and workflow-orchestrator packages) with zero `pairing-capability` dependency and deterministic `bench.rs` microbenchmarks.

**Scope.** Source units:
- `lattice-capability/ntt_ring` (`bench.rs`), `lattice-capability/discrete_gaussian` (`bench.rs`), `lattice-capability/mp12_trapdoor` (`bench.rs`), `lattice-capability/c12_mp_kem`, `lattice-capability/abdlop_commitment`, `lattice-capability/mlwe_envelope_pop`, `lattice-capability/lnp22_ve_prover`, and `lattice-capability/lnp22_ve_verifier`.

**Entry.** Multi-family protocol products. Independent of `Pairing and scalar algebraic capabilities` and upstream family-port milestones.

**Exit.** `CR-04`, `CR-07`–`CR-09`, `CR-11`, `CD-01`–`CD-03`, `CD-08`, `LC-08`, `R01`, `R09`, `X29`, `X31`, `E93`, and `E94`: constant-time `R_p = Z_p[X]/(X^{256}+1)` (`p ≡ 5 mod 8`) NTT/radix-`2^{18}` arithmetic, `[MP12]` trapdoor `T_0` setup zeroizing `R_Z`, `I_ν` `a_head` reconstruction, `∞`-hop 1D coset `reissue` (`R09`), `ABDLOP` commitments, `0x09` `T1` short-key PoP, exact (`c_bar = 1`) `E77`+`E84` 512-bit round-chained QROM Fiat–Shamir 1-step unchained `E_n` proof/verification (zero outer `FS[Π^t]` `X31`), and clean `bench.rs` execution.

**Deliverables.** Committed `lattice-capability` package with external `bench.rs` targets.

**Owner.** Cryptography implementer.

**Unblocks.** `concrete-kem-c12-mp-{cat5,cat3}`, `concrete-kem-dual-c12-bls12-381`, `concrete-envelope-mlwe-{cat5,cat3}`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, `concrete-proof-lnp22-ve-{cat5,cat3}`, `concrete-proof-dual-lnp22-schnorr-bls12-381`, and `adapter-chain-pq`.

### Pairing and scalar algebraic capabilities

**Purpose.** Build the generic classical pairing, scalar-hash, and pairing-protocol plan-selectable algebraic capabilities (`pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`) strictly below classical/`Alternative D` concretes and chain adapters (`adapter-chain-{base,pq}`), with deterministic in-package `bench.rs` microbenchmarks.

**Scope.** Source units:
- `pairing-capability/pairing_trait`, `pairing-capability/bn254_arkworks` (`bench.rs`), `pairing-capability/bn254_halo2curves` (`bench.rs`), `pairing-capability/bls12_381_arkworks` (`bench.rs`), and `pairing-capability/bls12_381_halo2curves` (`bench.rs`).
- `hash-to-scalar-capability/scalar_hash_trait`, `hash-to-scalar-capability/cshake256_scalar` (`bench.rs`, `tiny-keccak` `cSHAKE256` wide reduction + `crypto-bigint` for `Chain_PQ` `Alternative D` `S32`, zero `pairing-capability` dependency), and `hash-to-scalar-capability/keccak256_scalar` (`bench.rs`, `tiny-keccak` + `crypto-bigint` for classical `Base`, zero `pairing-capability` dependency).
- `pairing-protocol-capability/bb1_kem`, `pairing-protocol-capability/elgamal_envelope`, `pairing-protocol-capability/schnorr_prover`, and `pairing-protocol-capability/schnorr_verifier`.

**Entry.** Multi-family protocol products. Independent of `Lattice algebraic capabilities`.

**Exit.** `CR-04`, `CR-08`–`CR-11`, `CD-01`–`CD-03`, `CD-08`, `LC-08`, `S32`, and `E93`: subgroup rejection, exact `(p^12 - 1)/r` target-group byte equality across `arkworks` 0.6.0 and `halo2curves` 0.10.0 (`num-bigint` 0.4.8 in tests), CFRG base-point vectors, `cshake256_scalar` wide reduction and `keccak256_scalar` modulus reduction, and clean `bench.rs` microbenchmark execution.

**Deliverables.** Committed `pairing-capability`, `hash-to-scalar-capability`, and `pairing-protocol-capability` packages with external `bench.rs` targets.

**Owner.** Cryptography implementer.

**Unblocks.** Classical and `Alternative D` thin concretes; `adapter-chain-base` and `adapter-chain-pq`.

## Upstream family-port packages grouping

External cryptographic review (`R-03`), parallel `LI-01`/`LI-02` legal and `AES-256`/lattice/pairing export review, and `IW-05` custody recovery UX selection start when this grouping begins. Every `*-port` package builds leaf-to-entry (`declaration` → `error` → cohesive `dyn`-compatible `port` → `acceptance` → `call` → `reconcile` only where irreversible → `test-support` `port_substitute` and contract runners, plus `fuzz/fuzz_targets/*.rs` on untrusted family decoders; [cohesive-traits.md](../agents/standards/families/cohesive-traits.md)) with zero concrete or vendor types.

### OS and saga-custody family ports

**Purpose.** Establish 6 of the 13 dynamically dispatchable OS/process-boundary family ports and stateful `port_substitute`s — OS randomness, time, atomic filesystem I/O, fencing-token lease custody, at-rest custody encryption, and unresolvable-lease operator escalation (`storage-port` in `Ledger, storage, and swarm family ports` and `{lifecycle,credential-store,firewall,platform-paths,artifact-verifier,ipc}-port` in `Host, CAS, custody, settlement, and application-stage family ports` complete all 13).

**Scope.** Source units:
- `entropy-port/declaration`, `entropy-port/error`, `entropy-port/port`, `entropy-port/acceptance`, `entropy-port/call`, `entropy-port/port_substitute`.
- `clock-port/declaration`, `clock-port/error`, `clock-port/port`, `clock-port/acceptance`, `clock-port/call`, `clock-port/port_substitute`.
- `filesystem-port/declaration`, `filesystem-port/error`, `filesystem-port/port`, `filesystem-port/acceptance`, `filesystem-port/call`, `filesystem-port/reconcile`, `filesystem-port/port_substitute`.
- `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, `idempotency-store-port/acceptance`, `idempotency-store-port/call`, `idempotency-store-port/port_substitute`.
- `at-rest-cipher-port/declaration`, `at-rest-cipher-port/error`, `at-rest-cipher-port/port`, `at-rest-cipher-port/acceptance`, `at-rest-cipher-port/call`, `at-rest-cipher-port/port_substitute`.
- `operator-escalation-port/declaration`, `operator-escalation-port/error`, `operator-escalation-port/port`, `operator-escalation-port/acceptance`, `operator-escalation-port/call`, `operator-escalation-port/reconcile`, `operator-escalation-port/port_substitute`.

**Entry.** Multi-family protocol products. Independent of `Cryptographic and delivery family ports`.

**Exit.** `CR-05`, `CR-07`, `IW-05`, `SI-05`, `PR-04`, `XA-03`, `XA-04`, `XA-06`, `XA-10`, and `RO-05`: every port trait is cohesive and `dyn`-compatible and passes its reusable port-contract runner over its stateful `port_substitute` (including monotonic `FencingToken` rejection, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `ReplayedFailure` over additive-versioned data-only outcome records, and pre-custody `single_use_wrapper` move recovery).

**Deliverables.** Committed `{entropy,clock,filesystem,idempotency-store,at-rest-cipher,operator-escalation}-port` packages.

**Owner.** Daemon implementer with the cryptography implementer.

**Unblocks.** Ledger, storage, and swarm family ports; Host, CAS, custody, settlement, and application-stage family ports; OS/saga-custody adapters and cryptographic concretes; `plan-orchestrator`.

### Cryptographic and delivery family ports

**Purpose.** Establish the cohesive `dyn`-compatible cryptographic and delivery family ports (`hashing-port`, `kdf-port`, `signature-port`, `chain-forms-port`, `kem-port`, `envelope-port`, `proof-port`) with zero leaked algebraic types and reusable `test-support` producer/consumer contract runners.

**Scope.** Source units:
- `hashing-port/declaration`, `hashing-port/error`, `hashing-port/port` (concrete-independent byte-only `IHashingPort` over `merkle_commitment` root products, verified-streaming slices/challenges, `bytes64` digests, and `XOF` — **zero `SHAKE256` pinning on the port**), `hashing-port/acceptance`, `hashing-port/call`.
- `kdf-port/declaration`, `kdf-port/error`, `kdf-port/port`, `kdf-port/acceptance`, `kdf-port/call`.
- `signature-port/declaration`, `signature-port/error`, `signature-port/port` (cohesive `ISignaturePort` `sign`/`verify` over `uint16` `SignatureSchemeId` across all 8 schemes — zero address derivation, zero subset-only recovery, `0` `secp256k1` rotation/migration authority `X33`), `signature-port/acceptance`, `signature-port/call`.
- `chain-forms-port/declaration`, `chain-forms-port/error`, `chain-forms-port/port` (across Stage-1 `evm` `bytes20`/EIP-712 and Stage-2 `pq` `bytes64` `LC04` / `CAIP-2` `chainpq:<chain_id>` 512-bit `ML-DSA-87` `BS32`/`BS33` transcripts and explicit-`IntentNonce` `X33` intents), `chain-forms-port/acceptance`, `chain-forms-port/call`.
- `kem-port/declaration`, `kem-port/error`, `kem-port/port`, `kem-port/acceptance`, `kem-port/call`.
- `envelope-port/declaration`, `envelope-port/error`, `envelope-port/port` (recipient, `Alternative D`, and `Q17g` pairwise `0x0042`/`0x0051` envelopes), `envelope-port/acceptance`, `envelope-port/call`.
- `proof-port/declaration`, `proof-port/error`, `proof-port/port`, `proof-port/acceptance`, `proof-port/call`.

**Entry.** Multi-family protocol products. Independent of `OS and saga-custody family ports`.

**Exit.** `IC-05`, `CR-02`–`CR-05`, `CR-08`, `CR-09`, `CR-11`, `CD-01`, `CD-02`, `CD-08`, `EC-02`, `SW-04`, `LC-08`, `LC-13`, `PR-02`, `IW-05`, `R01`, `R09`, `LC04`, `BS32`, `BS33`, `S32`, `S40`, and `X33`: `hashing-port` stays concrete-independent without `SHAKE256` pinning, `kem-port/acceptance` refuses holder-assisted grant authorship under `IdentityScope::Entitlement` (`CD-08`), `signature-port/acceptance` enforces `0` `secp256k1` rotation/migration authority (`X33`) and zero subset-only recovery, `proof-port/acceptance` checks cross-slot KEM/envelope/chain-forms/`VerifierForm` agreement (`Alternative D` `S32` included), and unconsumed `single_use_wrapper` inputs recover by move on refusal.

**Deliverables.** Committed `{hashing,kdf,signature,chain-forms,kem,envelope,proof}-port` packages.

**Owner.** Cryptography implementer.

**Unblocks.** Ledger, storage, and swarm family ports; Payload-cipher and header-sidecar family ports; Host, CAS, custody, settlement, and application-stage family ports; cryptographic and chain concretes/adapters; `plan-orchestrator`.

### Ledger, storage, and swarm family ports

**Purpose.** Establish `chain-port` (spanning Stage-1 `Base` and Stage-2 `Chain_PQ`, including 2-of-3 `quorum_view`), `storage-port` (1 of the 13 injected process-boundary ports), `transport-port`, `discovery-port` (`admit_peers` and lock-free `aggregate`), and `seed-host-port` (`+ reconcile`) with data-only cross-family products and stateful `port_substitute`s.

**Scope.** Source units:
- `chain-port/declaration`, `chain-port/error`, `chain-port/port` (abstracting Stage-1 `Base` and Stage-2 `Chain_PQ` monotonic settlement tiers, `FF-04` registry-assigned `deployment_id`, `R10` dynamic post-registration unbounded supply, `BS36` zero-gas paginated `evaluate_authorization_batch`, `< 4 KiB` `CT-JMT-512` `ct_getProof` & `receipts_root_64B` metadata, `LC-11` delivery-only transitions, `CD-04` archive `E_n` recovery), `chain-port/acceptance`, `chain-port/call`, `chain-port/quorum_view`, `chain-port/port_substitute`.
- `storage-port/declaration`, `storage-port/error`, `storage-port/port`, `storage-port/acceptance`, `storage-port/call`, `storage-port/port_substitute`.
- `transport-port/declaration`, `transport-port/error`, `transport-port/port`, `transport-port/acceptance`, `transport-port/call`, `transport-port/port_substitute`.
- `discovery-port/declaration`, `discovery-port/error`, `discovery-port/port`, `discovery-port/acceptance`, `discovery-port/admit_peers`, `discovery-port/aggregate` (lock-free across `await`), `discovery-port/call`, `discovery-port/port_substitute` (Layer-2 `seeder-map` discovery `BS16` alongside magnet-sufficient `Deployment.locators` `BS20` with zero Layer-1 `ip:port` or static seeder snapshots `BX09`/`BX12`).
- `seed-host-port/declaration`, `seed-host-port/error`, `seed-host-port/port`, `seed-host-port/acceptance`, `seed-host-port/call`, `seed-host-port/reconcile`, `seed-host-port/port_substitute` (`obligated`/`voluntary` holdings + Option C1 `SW-04` random Merkle challenges).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports.

**Exit.** `IC-05`, `LC-01`–`LC-13`, `FF-04`, `CD-04`, `LI-01`, `XA-03`, `XA-04`, `XA-06`, `SW-01`–`SW-07`, `EC-02`, `EC-08`, `PR-05`, `R10`, `BS16`, `BS20`, `BS36`, `BX09`, `BX12`, and `X33`: `chain-port/quorum_view` enforces 2-of-3 agreement within `τ_soft` via `clock-port` (failing closed on divergence or staleness); `transport-port` and `discovery-port` exchange strictly typed locator and verified-piece products with zero shared engine handle and zero lock guards across `await`; `discovery-port/admit_peers` rejects bogon/malformed peers; and all five `port_substitute`s pass their port-contract runners.

**Deliverables.** Committed `{chain,storage,transport,discovery,seed-host}-port` packages.

**Owner.** Chain and daemon implementers.

**Unblocks.** Host, CAS, custody, settlement, and application-stage family ports; Swarm/storage adapters; `adapter-chain-base` and `adapter-chain-pq`; host/custody/settlement/stage implementations; `plan-orchestrator` and `settings-catalogue`.

### Payload-cipher and header-sidecar family ports

**Purpose.** Establish `cipher-port` (`AES-256-CTR` `64/64` checked-overflow counter layout) and separated cohesive non-irreversible `sidecar-stage-port` (no `reconcile`; nonce-unique `DerivationContext`, pre-decapsulation manifest/sidecar validation, and `KMAC256`/`BLAKE3` wrap/unwrap) at flat `<package>/<folder>` source-unit resolution.

**Scope.** Source units:
- `cipher-port/declaration`, `cipher-port/error`, `cipher-port/port`, `cipher-port/acceptance`, `cipher-port/call`.
- `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, `sidecar-stage-port/port`, `sidecar-stage-port/acceptance`, `sidecar-stage-port/call`.

**Entry.** Cryptographic and delivery family ports.

**Exit.** `IC-05`, `CR-01`, `CR-05`, `CR-06`, `CR-07`, `CR-11`, `FF-04`, and `EC-01`: checked counter overflow and `2^68` addressable-byte / alignment bounds enforced, nonce-unique `DerivationContext` proven, and unconsumed single-use piece-group keys returned by move on refusal.

**Deliverables.** Committed `cipher-port` and `sidecar-stage-port` packages.

**Owner.** Cryptography implementer.

**Unblocks.** Host, CAS, custody, settlement, and application-stage family ports; `concrete-cipher-aes-256-ctr`; `concrete-sidecar-stage`; `concrete-consumption-stage` and write-path stage concretes; `plan-orchestrator`.

### Host, CAS, custody, settlement, and application-stage family ports

**Purpose.** Define the remaining cohesive family-port packages covering the remaining 6 of all 13 injected OS/process/platform-boundary ports (`platform-paths`, `ipc`, `lifecycle`, `credential-store`, `firewall`, `artifact-verifier`), redirect/CAS/package-host/ingest, separated `custody` vs. `pairing-stage`, wallet/identity, payment/submission/publisher-proof/claim-verifier, and separated read-path `consumption-stage` vs. write-path irreversible application plan stages.

**Scope.** Package-role clusters, refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`:
- Host, OS keystore/firewall, & installer ports (completing all 13 injected process/platform-boundary families): `platform-paths-port`, `ipc-port`, `lifecycle-port` (`+ reconcile`), `credential-store-port` (`+ reconcile`), `firewall-port` (`+ reconcile`), `artifact-verifier-port`, and `redirect-port` (`+ reconcile`).
- CAS, package-host, & ingest ports: `cas-port` (`+ reconcile`), `package-host-port`, `ingest-port`.
- Custody, separated `Q17g` pairing stage, wallet, & identity ports: `custody-port` (`+ reconcile`), separated cohesive non-irreversible `pairing-stage-port` (no `reconcile`), `wallet-port` (`Base` EIP-712 & `Chain_PQ` `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` `BS32`), `identity-port`.
- Settlement & claim ports: `payment-port` (`+ reconcile`, `CAIP-19` `bytes64` `BS28`), `submission-port` (`+ reconcile`, zero separate `bundler` family `RO-01`/`RO-02`), `publisher-proof-port`, `claim-verifier-port`.
- Separated read-path consumption & write-path irreversible application plan-stage ports: separated cohesive non-irreversible read-path `consumption-stage-port` (no `reconcile`) and write-path irreversible `delivery-stage-port`, `identity-stage-port`, `first-finder-stage-port`, `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, `claim-stage-port` (each `+ reconcile`).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Payload-cipher and header-sidecar family ports.

**Exit.** `XA-01`–`XA-04`, `XA-06`, `XA-08`–`XA-11`, `SI-01`–`SI-20`, `ST-02`, `ST-06`, `IC-01`–`IC-08`, `PR-01`–`PR-12`, `EC-01`–`EC-08`, `FF-01`–`FF-09`, `CD-01`–`CD-06`, `CD-08`, `IW-01`–`IW-07`, `LC-03`, `LC-05`, `LC-09`–`LC-13`, `PC-01`–`PC-07`, `LI-01`, `RO-01`, `RO-02`, `R10`, `BS28`, `BS32`, `S30`, `S42`, `X33`, and `LC08` cohesive port declarations, `reconcile` surfaces (only on irreversible ports), reusable producer/consumer contract runners across all ports, and stateful `port_substitute`s on all OS/outside-service boundary ports validated.

**Deliverables.** Committed host, OS keystore/firewall, CAS, custody, `pairing-stage-port`, settlement, `consumption-stage-port`, and write-path `*-stage-port` packages.

**Owner.** Daemon and platform implementers.

**Unblocks.** Host, custody/pairing, settlement, and stage implementations; `plan-orchestrator` and `settings-catalogue`.

## Concrete and adapter implementation ring grouping

Every `concrete-*` and `adapter-*` package (`settings` [including zero-setting admissions refusing extra keys] → static `declaration` or read-only pre-fold `service_declaration` → `error` → `concrete` or `adapter`, plus coverage-guided `fuzz/` targets on untrusted settings and external decoders) depends strictly inward on upstream products, fixed-format/algebraic capabilities, and `*-port` packages, carries **zero production edges to sibling concrete or adapter packages** ([canary-and-halts.md](../agents/standards/families/canary-and-halts.md)), and is imported in production code solely by composition roots (and in concrete/adapter `[dev-dependencies]` test targets only when wiring declared inner in-process concretes; [placement.md](../agents/standards/structure/boundaries/placement.md), [integration.md](../agents/standards/testing/scopes/integration.md)).

### Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations

**Purpose.** Build the primary OS CSPRNG adapter and Category 5 post-quantum cryptographic concretes (`CT-MERKLE-512-4K-V1`, `KMAC256`, `ML-DSA-87`, and `[MP12]` `C12-MP` Category 5 KEM over `lattice-capability` with zero `pairing-capability` dependency) at flat `<package>/<folder>` source-unit resolution, calibrating engineering velocity across initial foundation, port, and concrete node-folder completions.

**Scope.** Source units:
- `adapter-entropy-os/settings`, `adapter-entropy-os/declaration`, `adapter-entropy-os/error`, `adapter-entropy-os/adapter` (`rand_core`/`getrandom`).
- `concrete-hashing-ct-merkle/settings`, `concrete-hashing-ct-merkle/declaration`, `concrete-hashing-ct-merkle/error`, `concrete-hashing-ct-merkle/tree_engine`, `concrete-hashing-ct-merkle/concrete` (`bench.rs`; `tiny-keccak` `cSHAKE256-512` + `SHAKE256`, `4 KiB` leaves, `3.125%` outboard, `u64le(i)`, `u64le(total_len)`, `0`-byte root check, Option C1 universal `Public` `asset_root` & CAS key).
- `concrete-kdf-kmac256/settings`, `concrete-kdf-kmac256/declaration`, `concrete-kdf-kmac256/error`, `concrete-kdf-kmac256/concrete` (`bench.rs`; `NIST SP 800-185` `KMAC256` over `tiny-keccak`).
- `concrete-signature-ml-dsa-87/settings`, `concrete-signature-ml-dsa-87/declaration`, `concrete-signature-ml-dsa-87/error`, `concrete-signature-ml-dsa-87/concrete` (`bench.rs`; pure-Rust `fips204` 0.5.0 Category 5 `ML-DSA-87`, `ctx ≤ 255 B`, hedged via `entropy-port` in narrow `deps`).
- `concrete-kem-c12-mp-cat5/settings`, `concrete-kem-c12-mp-cat5/declaration`, `concrete-kem-c12-mp-cat5/error`, `concrete-kem-c12-mp-cat5/concrete` (`bench.rs`; thin pure-Rust Category 5 `[MP12]` `Module-LWE` `IdentityScope::Asset` `Alternative B` concrete over `lattice-capability/c12_mp_kem`, trapdoor `T_0` **`issuance secret`** with `R_Z` erased, `e_{rest}` reconstructing `a_head` mod `p`, `O(1)` supply-independent sidecars `R01`, 1D integer Gaussian `reissue` `R09`, `SHAKE256` `FO` capsules, 0-byte `checkCapsule`, zero `pairing-capability` dep).

**Entry.** Lattice algebraic capabilities; OS and saga-custody family ports; Cryptographic and delivery family ports.

**Exit.** `CR-02`, `CR-03`, `CR-05`, `CR-08`, `CR-11`, `CD-08`, `EC-02`, `SW-04`, `R01`, `R09`, `E93`, and `E94`: zero-setting admissions refuse extra keys; NIST CAVP/ACVP/Wycheproof vectors pass; `∞`-hop `reissue` preserves invariants (`R09`); reusable producer, consumer, and port-contract runners pass; external `bench.rs` microbenchmarks execute cleanly; and upstream node-folder build velocity is calibrated.

**Stop criterion.** If velocity calibrated across the foundation, family-port, and primary cryptographic-concrete node folders shows remaining 3-OS packaging and `Chain_PQ` runtime scope exceeds available project funding (`R-04`), or an unresolvable soundness flaw surfaces, progression halts here.

**Deliverables.** Committed `adapter-entropy-os` and `concrete-{hashing-ct-merkle,kdf-kmac256,signature-ml-dsa-87,kem-c12-mp-cat5}` packages with `bench.rs` baselines and calibrated velocity record.

**Owner.** Cryptography implementer; project lead for velocity/staffing gate.

**Unblocks.** Downstream concrete and adapter milestones wiring inner cryptographic concretes in `[dev-dependencies]` test targets; `apps/installer`, `apps/daemon`, `apps/{relayer,claim-verifier,seed-host,wasm-demo,calibration,harness-demo}`, and external cryptographic review inputs.

### Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages

**Purpose.** Complete the remaining OS/saga-custody process-boundary adapters and all thin per-identifier classical, hybrid, and post-quantum hashing, KDF, signature (all remaining 7 of 8 schemes), chain-forms (`evm` and `pq`), cipher, KEM, envelope, and delivery-proof concrete packages with zero sibling-concrete edges.

**Scope.** Package-role clusters, refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`:
- OS & saga-custody adapters: `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb` (`redb` 4.3.0 monotonic `FencingToken` leases, encrypted `single_use_wrapper` custody, additive-versioned data-only outcome records), `adapter-at-rest-cipher-aes-gcm` (`aes-gcm`), and `adapter-operator-escalation-ipc`.
- Hashing, KDF, remaining 7 `concrete-signature-*` packages, chain-forms (`evm` & `pq`), & cipher thin concretes:
  - `concrete-hashing-blake3-bao` (`bench.rs`), `concrete-kdf-blake3-keyed` (`bench.rs`), and `concrete-cipher-aes-256-ctr` (`AES-256-CTR` `64/64` checked counter overflow `CR-01`, `bench.rs`);
  - remaining 3 hedged signature concretes taking `entropy-port` in narrow `deps` and forbidding `RFC 10073` component-key reuse (`S40`): `concrete-signature-ml-dsa-65` (`bench.rs`), `concrete-signature-composite-mldsa87-p384` (`RFC 10073` `.49` `P-384` floor `S40`, `bench.rs`), and `concrete-signature-composite-mldsa65-p384` (`RFC 10073` `.46` `P-384` floor `S40`, `bench.rs`);
  - all 4 deterministic signature concretes holding **zero** `entropy-port` in `deps`: `concrete-signature-ed25519`, `concrete-signature-secp256k1` (Stage-1 `Base` chain layer only, `0` rotation/migration authority `X33`), `concrete-signature-p256` (`LC08`), and `concrete-signature-p384` (`LC08`);
  - zero-setting `concrete-chain-forms-evm` (`20 B` `bytes20`, EIP-712, `ChainedSchnorr`/`UnchainedLnp22`/`AlternativeDConjunctive` transcripts) and `concrete-chain-forms-pq` (`64 B` `bytes64` `LC04`, `CAIP-2` `chainpq:<chain_id>` 512-bit `ML-DSA-87` explicit-nonce intents `BS32`, `BS33`).
- Category 3 PQ, `Alternative D`, & classical KEM thin concretes: `concrete-kem-c12-mp-cat3` (`bench.rs`, zero `pairing-capability` dep), `concrete-kem-dual-c12-bls12-381` (`Alternative D` `IdentityScope::Entitlement` `S32`, `bench.rs`), `concrete-kem-bb1-bls12-381-arkworks` (`bench.rs`), `concrete-kem-bb1-bls12-381-halo2curves` (`bench.rs`), `concrete-kem-bb1-bn254-arkworks` (`bench.rs`), and `concrete-kem-bb1-bn254-halo2curves` (`bench.rs`).
- Post-quantum (`cat5`/`cat3`), pairwise `Q17g` `ML-KEM`, `Alternative D`, & classical envelope thin concretes: `concrete-envelope-mlwe-cat5` (`bench.rs`) and `concrete-envelope-mlwe-cat3` (`bench.rs`) (`(seed_B, t_B)` + `0x09` `T1` PoP + stream mask over `lattice-capability/mlwe_envelope_pop`, zero `pairing-capability` dep); `concrete-envelope-ml-kem-1024` (`bench.rs`) and `concrete-envelope-ml-kem-1024-p384` (`bench.rs`) (`0x0042`/`0x0051` hedged `Q17g` pairwise envelopes wired behind `envelope-port` at composition roots — never concrete-to-concrete — `FIPS 203` §7.2 `ek` check, `dk_pair` & coin `m` zeroization `IW-05`, `X33`, zero `pairing-capability` dep); `concrete-envelope-dual-mlwe-elgamal-bls12-381` (`Alternative D` `S32`, `bench.rs`); and `concrete-envelope-elgamal-{bls12-381,bn254}-{arkworks,halo2curves}` (`bench.rs`).
- Post-quantum (`cat5`/`cat3`), `Alternative D`, & classical delivery-proof thin concretes: `concrete-proof-lnp22-ve-cat5` (`bench.rs`) and `concrete-proof-lnp22-ve-cat3` (`bench.rs`) (`E77` exact `c_bar = 1` + `E84` 512-bit round-chained QROM FS 1-step unchained `E_n` over `lattice-capability/{lnp22_ve_prover,lnp22_ve_verifier}`, zero outer `FS[Π^t]` `X31`, zero `pairing-capability` dep); `concrete-proof-dual-lnp22-schnorr-bls12-381` (`Alternative D` conjunctive `T3` proof `S32`, `bench.rs`); and `concrete-proof-schnorr-{bls12-381,bn254}-{arkworks,halo2curves}` (`bench.rs`).

**Entry.** Lattice algebraic capabilities; Pairing and scalar algebraic capabilities; OS and saga-custody family ports; Cryptographic and delivery family ports; Payload-cipher and header-sidecar family ports.

**Exit.** `CR-01`–`CR-05`, `CR-07`–`CR-09`, `CR-11`, `CD-01`–`CD-03`, `CD-08`, `EC-06`, `LC-08`, `LC-13`, `IW-05`, `IW-07`, `SI-05`, `PR-04`, `XA-03`, `XA-04`, `XA-06`, `XA-10`, `RO-05`, `R01`, `R09`, `LC04`, `LC08`, `BS32`, `BS33`, `S32`, `S40`, `X29`, `X31`, `X33`, and `E93` proven via producer, consumer, and deterministic port-contract runners, coverage-guided `fuzz/` targets, and external `bench.rs` targets.

**Deliverables.** Committed OS/saga-custody adapter packages and all thin cryptographic, chain-forms (`evm`, `pq`), cipher, KEM, envelope, and delivery-proof concrete packages.

**Owner.** Cryptography and daemon implementers.

**Unblocks.** Downstream concrete and adapter milestones wiring inner cryptographic, cipher, and chain-forms concretes in `[dev-dependencies]` test targets; composition-root milestones (`apps/*`).

### Swarm transport, peer discovery, storage, and seed-host adapters

**Purpose.** Implement crash-consistent `redb` table storage, `librqbit` soft-fork swarm transport with post-SHA-1 Option C1 Merkle verification, data-only multi-source peer discovery, and `bytes64`-keyed owned/delegated ciphertext seed hosting at flat `<package>/<folder>` source-unit resolution.

**Scope.** Source units:
- `adapter-storage-redb/settings`, `adapter-storage-redb/declaration`, `adapter-storage-redb/error`, `adapter-storage-redb/adapter` (`redb` 4.3.0 additive-versioned tables across all 6 `ST-02` store roots, zero persisted errors).
- `adapter-transport-rqbit/settings`, `adapter-transport-rqbit/declaration`, `adapter-transport-rqbit/error`, `adapter-transport-rqbit/piece_verifier`, `adapter-transport-rqbit/adapter` (`librqbit` 9.0.1 `chaintorrent-overlay` kept strictly private; `MerkleStreamNative` reserved for V2).
- `adapter-discovery-local/settings`, `adapter-discovery-local/declaration`, `adapter-discovery-local/error`, `adapter-discovery-local/adapter`; `adapter-discovery-dht/settings`, `adapter-discovery-dht/declaration`, `adapter-discovery-dht/error`, `adapter-discovery-dht/adapter`; `adapter-discovery-pex/settings`, `adapter-discovery-pex/declaration`, `adapter-discovery-pex/error`, `adapter-discovery-pex/adapter`.
- `adapter-discovery-tracker/settings`, `adapter-discovery-tracker/declaration`, `adapter-discovery-tracker/error`, `adapter-discovery-tracker/adapter`; `adapter-discovery-seeder-map/settings`, `adapter-discovery-seeder-map/declaration`, `adapter-discovery-seeder-map/error`, `adapter-discovery-seeder-map/adapter` (Layer-2 `seeder-map` discovery `BS16` reading authenticated magnet-sufficient `Deployment.locators` `BS20` via `chain-port/call` with zero Layer-1 `ip:port` or static seeder snapshots `BX09`/`BX12`).
- `adapter-seed-host-owned/settings`, `adapter-seed-host-owned/declaration`, `adapter-seed-host-owned/error`, `adapter-seed-host-owned/adapter`; `adapter-seed-host-rqbit/settings`, `adapter-seed-host-rqbit/declaration`, `adapter-seed-host-rqbit/error`, `adapter-seed-host-rqbit/adapter` (Option C1 random streaming Merkle challenges `SW-04`).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations; Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages.

**Exit.** `SW-01`–`SW-07`, `EC-02`, `ST-02`, `ST-06`, `PR-05`, `XA-03`, `XA-10`, `BS16`, `BS20`, `BX09`, and `BX12`: SHA-1-passing Merkle-corrupt pieces rejected by `piece_verifier` before storage; `adapter-discovery-*` consumes locator data products alone with zero `adapter-transport-rqbit` dependency; random Option C1 Merkle challenges catch false delegated custody reports (`SW-04`); and deterministic port-contract runners pass across all nine packages.

**Deliverables.** Committed `adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-discovery-{local,dht,pex,tracker,seeder-map}`, and `adapter-seed-host-{owned,rqbit}` packages plus `librqbit` upstream hook PRs.

**Owner.** Daemon implementer.

**Unblocks.** `apps/{installer,daemon,relayer,claim-verifier,seed-host,harness-demo}` and Demonstrable dogfood milestone: an install resolves against the swarm.

### Stage-1 Base and Stage-2 Chain_PQ chain adapters and header-sidecar concrete

**Purpose.** Implement Stage-1 `adapter-chain-base` (privately owning EVM Solidity `contracts/evm` on public-plaintext `Base`), Stage-2 `adapter-chain-pq` (privately owning `Hyperion` PQ Solidity `contracts/pq`, `< 4 KiB` `CT-JMT-512` `ct_proof_transport`, and `b_freeze_importer` targeting first-party `Chain_PQ`), and separated non-irreversible `concrete-sidecar-stage` at flat `<package>/<folder>` source-unit resolution.

**Scope.** Source units:
- `adapter-chain-base/settings`, `adapter-chain-base/service_declaration` (pre-fold read-only capability session), `adapter-chain-base/error`, `adapter-chain-base/rpc_transport` (`0-RTT`-rejecting `XA-11` TLS 1.3 + `XA-10` backoff), `adapter-chain-base/abi_bindings`, `adapter-chain-base/archive_decoder`, and `adapter-chain-base/adapter` (`alloy` 2.5.0).
  - Privately owns and verifies EVM Solidity Foundry `contracts/evm`: `ParameterSets`, `PairingLib` (`BLS12-381` `EIP-2537` & `BN254` `EIP-196`/`197`), `DeliveryVerifier`, `IdentityAccount` (`ERC-1271` + explicit `IntentNonce` `X33`), `Binding` (mandatory Day-1 `bytes64` `pq_key_commitment` + self-signed `ML-DSA-87` rotation calldata guard `X33`), `$0.00` public-only + public dogfood `Registry` (`LC-03`, `S23`, `FF-04` registry-assigned `deployment_id` under state lock, `LI-01` `contentTerms`), `Erc721Entitlement` (`CRQ-SUPPLY-AND-PRICING` dynamic post-registration unbounded supply `R10`/`X19`/`BS36`, `LC-11` disabled direct transfer/approval + reentrancy guard + zero transition without recorded envelope), `EnvelopeKeys` (`LC-08`), `Locks`, `Escrow` (`PC-02`), `Claims` (`CT-CLAIM-VOUCHER-V1` + `VoucherNonce`), `VerifierKeys` (`PC-07`), `P256AttestationVerifier` (`RIP-7212` `LC08`), `AdapterRegistry` (`R-14`), and `[Contract]Mock.sol`.
- `adapter-chain-pq/settings`, `adapter-chain-pq/service_declaration` (pre-fold read-only capability session), `adapter-chain-pq/error`, `adapter-chain-pq/ct_proof_transport` (`< 4 KiB` `CT-JMT-512` `ct_getProof` & `receipts_root_64B` proofs over `0-RTT`-rejecting `XA-11` TLS 1.3), `adapter-chain-pq/abi_bindings`, `adapter-chain-pq/b_freeze_importer` (`HARD` `B_freeze` snapshot importer `LC09`, `S43`, `BS26`, `R11`, `R13` preserving offline holders, auto-refunding active undelivered `Base` `T2` locks, zero swarm re-encryption), and `adapter-chain-pq/adapter`.
  - Privately owns and verifies `Hyperion`/Yul-IR PQ Solidity `contracts/pq` (`64 B` `bytes64` native accounts `LC04`, `FF-04` state-locked `deployment_id`, `R10` dynamic unbounded supply, `LC-11` delivery-only/reentrancy-guarded transitions, `LC07` `Sponsorship Envelope`s / `QuotaAllowance`s / `VoucherChannelEscrow` `BS32`) targeting the open reproducible `Hash-Card`-anchored first-party `Chain_PQ` runtime (`LC09`, `BS35`) on `theQRL/go-qrl` 512-bit `QRVM` + single-slot `CometBFT` `ABCI 2.0` (`~1.5–2.0 s` `HARD` Era-1 PoA `N >= 21` `< 1/3` `IValidatorPowerAdapter`, two-stage `< 150 µs` mempool `BS22`, 3D vector metering `[exec_gas, transient_witness_bytes, archive_bytes]` + `StateSlotQuota` `Q15`, permanent `tx_envelope_root_64B` `E_n` vs. prunable `witness_root_64B` `π` `BS08`/`BS23`), keeping confidential third-party paid catalogs gated on `Chain_PQ` (`LC-03`, `S23`) and [private-projects.md](features/private-projects.md) deferred.
  - Enforces exact `Chain_PQ` `QRVM` precompile boundaries: `0x03` `ML-DSA-87`, `CSHAKE256_512` (`S45`), `0x06`, `0x08`–`0x0A`, `0x0B` contract-only `p256`/`p384` attestation verification (`LC08`, `S40`) strictly forbidden at sender authentication, `0x0C`–`0x0E` (V2+ `0x0C` `pqStarkVerify` seam, `0x0D` `sha512hash` serving the `RFC 10073` composite hybrid transition window / `RFC 9964` `AKP` / npm `sha512`, `0x0E` `ctRandaoBeacon` + bounded system `EndBlock` hooks `BS31`), and conjunctive-only `0x10`–`0x19` for `Alternative D` (`S32`), with **`0x01` (`ecrecover`) and `0x07` disabled from genesis across all paths** (`LC01`, `BS27`, `BS29`) and inherited `0x02`/`0x04`/`0x05` `QRVM` utility precompiles held at their pre-work disposition gate.
- `concrete-sidecar-stage/settings`, `concrete-sidecar-stage/declaration`, `concrete-sidecar-stage/error`, `concrete-sidecar-stage/wrap_unwrap` (`bench.rs`), `concrete-sidecar-stage/stage` (implementing separated non-irreversible `sidecar-stage-port` with no `reconcile`).

**Entry.** Lattice algebraic capabilities; Pairing and scalar algebraic capabilities; OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Payload-cipher and header-sidecar family ports; Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations; Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages (with the pre-work `0x02`/`0x04`/`0x05` `QRVM` utility-precompile disposition gate closed ahead of freezing `adapter-chain-pq` / `contracts/pq`).

**Exit.** `IC-05`, `LC-01`–`LC-13`, `FF-04`, `CR-06`, `CR-08`, `CR-09`, `CR-11`, `CD-03`, `CD-04`, `EC-01`, `PC-02`, `PC-03`, `PC-07`, `LI-01`, `XA-04`, `XA-10`, `XA-11`, `R10`, `R11`, `R13`, `LC01`, `LC04`, `LC07`–`LC09`, `S23`, `S32`, `S40`, `S43`, `S45`, `BS08`, `BS19`–`BS39`, `R-14`, `X33`, and `AS-13`: `forge build`/`forge fmt --check`/`forge test`/`Slither` on `contracts/evm`, `Hyperion`/Yul-IR SAST/KATs/`0x01`+`0x07`-disabled/`B_freeze` parity on `contracts/pq`, and negative `R-27` (`S40`/`X31`/`X33`) suites pass against `protocol-products` generators; pre-fold `service_declaration` readers perform zero mutations; and `concrete-sidecar-stage` validates manifest/sidecar roots before decapsulation.

**Deliverables.** Committed `adapter-chain-base` (with private `contracts/evm`), `adapter-chain-pq` (with private `contracts/pq` and `b_freeze_importer`), and `concrete-sidecar-stage` (`bench.rs`) packages.

**Owner.** Chain, contract, and cryptography implementers.

**Unblocks.** Application plan-stage concretes (`concrete-sidecar-stage` `[dev-dependencies]` test targets); `apps/{daemon,installer,relayer,claim-verifier,seed-host,wasm-demo,calibration,harness-demo}` and scheduled `orchestrate` live port verification.

### Host, IPC, CAS, package-host, and upstream ingest adapters

**Purpose.** Build the 3-OS directory, OS keystore (`credential-store-port`), consented host firewall (`firewall-port`), authenticated `XA-02` IPC, persistent OS service-lifecycle, `XA-08` signed-artifact verification, compensable npm redirect, atomic `CT-MERKLE-512-4K-V1` tarball CAS, loopback npm registry, and `ECDSA P-256` upstream ingest adapter packages.

**Scope.** Package-role clusters, refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`:
- `adapter-platform-paths-linux`, `adapter-platform-paths-macos`, `adapter-platform-paths-windows`; `adapter-ipc-unix-socket`, `adapter-ipc-named-pipe` (`XA-02` daemon-owned local-presence confirmation).
- `adapter-credential-store-macos-keychain`, `adapter-credential-store-windows-dpapi`, `adapter-credential-store-linux-secret-service`; `adapter-firewall-windows`, `adapter-firewall-macos`, `adapter-firewall-linux` (`SI-19`, `ST-06`).
- `adapter-lifecycle-systemd`, `adapter-lifecycle-launchd`, `adapter-lifecycle-windows-service`, `adapter-lifecycle-scheduled-task`; `adapter-artifact-verifier-sigstore`, `adapter-artifact-verifier-authenticode`, `adapter-artifact-verifier-apple-notarization`; `adapter-redirect-npm`.
- `adapter-cas-filesystem` (universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, atomic temp-then-rename commit, zero symlinks), `adapter-package-host-npm` (portable tarball URLs, client-evidence alias lookup failing closed on competing roots `PR-02`, zero metadata store `PR-09`), and `adapter-ingest-npm` (`LC08`).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Host, CAS, custody, settlement, and application-stage family ports; Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations; Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages.

**Exit.** `XA-01`, `XA-02`, `XA-08`, `XA-09`, `SI-03`–`SI-07`, `SI-19`, `ST-02`, `ST-06`, `IC-02`, `IC-03`, `IC-06`, `PR-01`, `PR-02`, `PR-04`–`PR-06`, `PR-09`, `FF-01`, `IW-04`, `S30`, and `LC08` proven across producer, consumer, and deterministic port-contract runners plus coverage-guided `fuzz/` targets.

**Deliverables.** Committed host, credential-store, firewall, IPC, lifecycle, artifact-verifier, redirect, CAS, package-host, and ingest adapter packages.

**Owner.** Platform and daemon implementers.

**Unblocks.** `apps/{installer,daemon,desktop,cli,claim-verifier,seed-host,harness-demo}`.

### Custody, reader-pairing, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations

**Purpose.** Build `adapter-custody-keyring` (over `credential-store-port`) separated from cohesive `concrete-q17g-pairing-stage` (`pairing-stage-port`), signing-only external wallet adapters (`Base` EIP-712 & `Chain_PQ` `ct_signIntent` `BS32`), `W3C CID`/`AKP` DID identity concretes, `CAIP-19` `bytes64` payment adapters, explicit-`IntentNonce` submission adapters, publisher-proof adapters, and `CT-CLAIM-VOUCHER-V1` client adapter.

**Scope.** Package-role clusters, refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`:
- `adapter-custody-keyring` (composing over injected `credential-store-port`, holder-scoped `filesystem-port`, `at-rest-cipher-port`, and `entropy-port`: `root`-only `holder_seed`, `R_Z`-erased `issuance secret`, lease-fenced upgrades verifying re-derived public keys **and held-envelope credential decryption before retiring old blobs and wrapping keys** `IW-02`/`IW-04`, plus `IW-05` fresh-profile `root` recovery without silent principal change) and separated cohesive `concrete-q17g-pairing-stage` (implementing `pairing-stage-port` with no `reconcile`, invoking `envelope-port` with `concrete-envelope-ml-kem-{1024,1024-p384}` `0x0042`/`0x0051` wired at composition roots — never concrete-to-concrete — `entropy-port`, and `at-rest-cipher-port`, `dk_pair` & coin `m` erased `IW-05`).
- `adapter-wallet-eip1193`, `adapter-wallet-walletconnect` (signing-only `IW-07`: `eip155` EIP-712 on Stage-1 `Base` and `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` 512-bit `ML-DSA-87` on Stage-2 `Chain_PQ` `BS32`); `concrete-identity-publisher-authority`, `concrete-identity-escrow` (`W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` thumbprint with `priv` forbidden + `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID `S42`).
- `adapter-payment-native`, `adapter-payment-contract-asset` (`CAIP-19`-mapped `bytes64` `payment_asset_id` `BS28`); `adapter-submission-self-funded` (`RO-02`), `adapter-submission-paymaster`, `adapter-submission-relayer` (`RO-01`, Stage-1 `Base` `ERC-4337` & Stage-2 `Chain_PQ` native `LC07` `Sponsorship Envelope`s & `QuotaAllowance`s, zero separate `bundler` family, `0-RTT`-rejecting `XA-11` TLS 1.3, explicit `IntentNonce` `X33`); `adapter-publisher-proof-provenance`, `adapter-publisher-proof-maintainer-oauth`; and `adapter-claim-verifier-attestor` (`0-RTT`-rejecting `XA-11` TLS 1.3 `CT-CLAIM-VOUCHER-V1` `X33`).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Host, CAS, custody, settlement, and application-stage family ports; Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations; Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages (with the `IW-05` fresh-profile `root` custody recovery UX selection gate resolved ahead of authoring recovery folders).

**Exit.** `IW-01`–`IW-07`, `LC-05`, `LC-10`, `LC-13`, `RO-01`, `RO-02`, `PC-01`–`PC-07`, `XA-03`, `XA-11`, `LC07`, `BS28`, `BS32`, `S42`, and `X33` proven across producer, consumer, and deterministic port-contract runners.

**Deliverables.** Committed `adapter-custody-keyring`, `concrete-q17g-pairing-stage`, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementation packages.

**Owner.** Daemon, cryptography, and chain implementers.

**Unblocks.** Application plan-stage concretes (`concrete-identity-*` and `concrete-q17g-pairing-stage` `[dev-dependencies]` test targets); `apps/{installer,daemon,desktop,cli,relayer,claim-verifier,seed-host,calibration,harness-demo}`.

### Application plan-stage concretes

**Purpose.** Build separated read-path `concrete-consumption-stage` (2-of-3 quorum attempt/decrypt/`HARD` zeroization) and the write-path irreversible application plan-stage concretes (`concrete-{delivery,identity,first-finder,resolution,install,publish,claim}-stage`) with zero sibling-concrete edges.

**Scope.** Package-role clusters, refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`:
- Separated non-irreversible read-path `concrete-consumption-stage` (implementing `consumption-stage-port` with no `reconcile`, invoking `sidecar-stage-port` with `concrete-sidecar-stage` wired at composition roots — never concrete-to-concrete — 2-of-3 `chain-port/quorum_view` `XA-06`, `EC-03`–`EC-08`, `HARD`-gated zeroization) and unified write-path irreversible `concrete-delivery-stage` (implementing `delivery-stage-port` `+ reconcile` across mint, resale, asset-scope grant, archive `E_n` recovery, and claim-lineage delivery `CD-01`–`CD-06`, `CD-08`).
- Write-path irreversible `concrete-identity-stage` (`LC-13`), `concrete-first-finder-stage` (foreground-non-blocking First Finder bootstrap with `FF-04` registry-assigned `deployment_id` under state lock and immediate encryptor `k_j` zeroization `CR-05`, `FF-01`–`FF-09`), `concrete-resolution-stage` (strict 5-stage hedged `PR-03` resolution + `PCN-CACHE-ONLY-MODE` `SI-20` zero chain/relayer/swarm traffic + `PR-10`/`PR-11` `SET_MATCH`), `concrete-install-stage` (`SI-01`–`SI-20`), `concrete-publish-stage` (`CRQ-SUPPLY-AND-PRICING` dynamic post-registration unbounded supply `R10`, `$0.00`- and `LI-01`-guarded `Base` publishing vs. `Chain_PQ` catalogs `LC-03`), and `concrete-claim-stage` (First-Finder-independent `CT-CLAIM-VOUCHER-V1` claims `PC-01`–`PC-07`).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Payload-cipher and header-sidecar family ports; Host, CAS, custody, settlement, and application-stage family ports; Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations; Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages; Stage-1 Base and Stage-2 Chain_PQ chain adapters and header-sidecar concrete; Custody, reader-pairing, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations (ordering `concrete-{first-finder,delivery,consumption,identity}-stage` ahead of `concrete-{resolution,install,publish,claim}-stage`).

**Exit.** `SI-01`–`SI-20`, `IC-01`–`IC-08`, `PR-03`, `PR-06`–`PR-12`, `EC-01`–`EC-08`, `FF-01`–`FF-09`, `CD-01`–`CD-06`, `CD-08`, `IW-01`–`IW-07`, `CR-05`, `CR-07`, `LC-03`, `LC-05`, `LC-09`, `LC-11`–`LC-13`, `PC-01`–`PC-07`, `LI-01`, `XA-03`, `XA-06`, `XA-10`, `R10`, and `X33` proven via stage producer/consumer contract tests wiring real declared inner in-process concretes and upstream OS/service `port_substitute`s.

**Deliverables.** Committed `concrete-consumption-stage` and `concrete-{delivery,identity,first-finder,resolution,install,publish,claim}-stage` packages.

**Owner.** Daemon and platform implementers.

**Unblocks.** `apps/{installer,daemon,seed-host,wasm-demo,calibration,harness-demo}`.

## Orchestrator and core installer/daemon composition grouping

`plan-orchestrator` and `settings-catalogue` depend strictly on upstream shared-product packages (`boundary-wrappers`, `protocol-products`) and family ports (`*-port`) — **excluding** fixed canonical-format `canonical-codec`, plan-selectable algebraic capabilities, concretes, and adapters — building at flat `<package>/<folder>` source-unit resolution ahead of the core `apps/installer` and `apps/daemon` composition roots.

### Pre-fold DAG orchestrator and unified settings catalogue

**Purpose.** Build the five-phase pre-fold DAG fold, flat saga runner, background lapsed-lease completer (`plan-orchestrator`), and unified `ST-01`–`ST-08` settings catalogue (`settings-catalogue`) over upstream shared products and `*-port` packages alone.

**Scope.** Source units:
- `plan-orchestrator/error` (distinct `ConfigurationRefusal`, `ServiceDeclarationRefusal`, `CompositionRefusal`, and `OrchestratorError` carrying stage attribution, compensation errors, uniquely owned opaque source downcasting, and consuming `single_use_wrapper` extraction across failed and unexecuted DAG stages).
- `plan-orchestrator/plan_intake` (`+ fuzz`; pre-parse document size ceilings, additive schema-version admission, untrusted configuration narrowing, and total identifier spelling mapping returning `ConfigurationRefusal`) and `plan-orchestrator/declaration_graph` (declaration collection and inner-selection cycle check invoked by composition roots in Phase (1), returning `CompositionRefusal`).
- `plan-orchestrator/fold` (pre-construction DAG fold over declarations and plan parameters enforcing per-stage family `acceptance`, service-adapter form expectations, single-use single-consumer uniqueness, crash-repetition plan admission, and `compensable`/`terminal`/`resumable` finality ordering), `plan-orchestrator/saga_runner` (flat DAG execution, run-level saga custody via `idempotency-store-port` and `at-rest-cipher-port`, reverse-topological compensation, and finalizers), and `plan-orchestrator/completer` (background lapsed-lease reconciliation and `operator-escalation-port` alerts).
- `settings-catalogue/declaration`, `settings-catalogue/error`, `settings-catalogue/admission` (`+ fuzz`), `settings-catalogue/document_codec` (`+ fuzz`), and `settings-catalogue/catalogue` (`ST-01`–`ST-08` typed schema definitions, all 6 repointable store roots `ST-02` refusing coinciding roots `ST-03`, reinstall override preservation `ST-07`, Stage-1 `Base` & Stage-2 `Chain_PQ` network profiles, active `RO-07` upload/CPU settings, `ST-08`/`LC-03`/`LC-11`/`FF-04`/`S40`/`X31`/`X33`/`XA-11` forbidden-setting refusals, secret-free additive-versioned export/import `ST-04`, and durable `consent_trace` records `SI-19`/`SI-20`/`ST-05` including `PCN-CACHE-ONLY-MODE`, ~2x disclosure, and the reserved unavailable website `account-link` step over `storage-port`).

**Entry.** OS and saga-custody family ports; Cryptographic and delivery family ports; Ledger, storage, and swarm family ports; Payload-cipher and header-sidecar family ports; Host, CAS, custody, settlement, and application-stage family ports.

**Exit.** `XA-01`, `XA-03`, `XA-04`, `IC-04`, `IC-05`, `IC-09`, `SI-10`, `SI-17`, `SI-19`, `SI-20`, `ST-01`–`ST-08`, `RO-05`, and `NF-R13`: pre-parse size breaches, unsupported schema versions, unmapped member spellings, declaration cycles, single-use multi-consumer edges, coinciding store roots, and uncompensated post-admission refusal orderings are refused before construction or side effects; coverage-guided `fuzz/fuzz_targets/*` targets, reverse-topological compensation, single-use input recovery, and lapsed-lease completion pass over `port_substitute`s.

**Deliverables.** Committed `plan-orchestrator` and `settings-catalogue` packages (with coverage-guided `fuzz/` targets).

**Owner.** Daemon implementer.

**Unblocks.** `apps/{installer,daemon,desktop,cli,relayer,claim-verifier,seed-host,wasm-demo,calibration,harness-demo}` and TypeScript `shells/*`.

### Shared installation coordinator and local daemon composition roots

**Purpose.** Wire the shared 3-OS installation coordinator (`apps/installer`) and single-instance machine daemon (`apps/daemon`) composition roots under the five-phase startup and reverse-order drain-to-deadline teardown lifecycle ([composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md)), direct workspace instrumentation collectors, named plan tests, and signed `cargo-dist` packages.

**Scope.** Package-role clusters, refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`:
- `apps/installer` (5-phase fold and execution of compensable onboarding, all 6 `ST-02` store-root paths, `SI-19`/`SI-20` consent/`PCN-CACHE-ONLY-MODE`/~2x disclosures + reserved unavailable `account-link` trace entry, reinstall override preservation `ST-07`, store permissioning, OS service persistence & consented `firewall-port` rules, reversible npm redirect, active 5-state health probe `IC-08`, single-command repair, signed atomic update, and state-preserving uninstall plans, plus `cargo-dist` 0.32.0 packaging verified through `artifact-verifier-port`).
- `apps/daemon` (Phase (1) `plan_intake` + `declaration_graph` cycle check & member `settings` admissions; Phase (2) static declarations + pre-fold `adapter-chain-{base,pq}` `service_declaration` reads; Phase (3) `fold`; Phase (4) deepest-inner-first construction with holder-scoped least-authority handles, wiring `concrete-envelope-ml-kem-{1024,1024-p384}` behind `envelope-port` into `concrete-q17g-pairing-stage` and `concrete-sidecar-stage` behind `sidecar-stage-port` into `concrete-consumption-stage`; Phase (5) driving `adapter-package-host-npm` and `XA-02` `adapter-ipc-*` listeners, active `RO-07` upload-bandwidth/idle-CPU limiters, `XA-04` intact two-arm errors, and **reverse-order drain-to-deadline shutdown teardown flushing the direct instrumentation collector last `NF-R13`**).
  - Includes named plan tests covering `SI-20` zero-traffic `PCN-CACHE-ONLY-MODE` (`AS-30`), strict 5-stage hedged `PR-03` resolution, foreground-non-blocking `FF-04` First Finder (`k_j` zeroization), identity binding/`concrete-q17g-pairing-stage`/`IW-04` custody upgrade/revocation, `concrete-delivery-stage` mint/resale/grant/archive recovery, `concrete-consumption-stage` 2-of-3 quorum decrypt + `HARD` zeroization, `$0.00`- and `LI-01`-guarded `Base` / `Chain_PQ` publishing (`R10`), and `CT-CLAIM-VOUCHER-V1` claims.

**Entry.** Pre-fold DAG orchestrator and unified settings catalogue; Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations; Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages; Swarm transport, peer discovery, storage, and seed-host adapters; Stage-1 Base and Stage-2 Chain_PQ chain adapters and header-sidecar concrete; Host, IPC, CAS, package-host, and upstream ingest adapters; Custody, reader-pairing, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations; Application plan-stage concretes.

**Exit.** `SI-03`–`SI-20`, `IC-01`–`IC-09`, `ST-01`–`ST-08`, `PR-01`–`PR-12`, `FF-01`–`FF-09`, `CD-01`–`CD-06`, `CD-08`, `EC-01`–`EC-08`, `IW-01`–`IW-07`, `LC-01`–`LC-13`, `PC-01`–`PC-07`, `LI-01`, `RO-03`–`RO-08`, `XA-01`–`XA-04`, `XA-06`, `XA-08`–`XA-10`, `NF-R13`, and `AS-03`–`AS-14`, `AS-18`, `AS-19`, `AS-22`–`AS-26`, `AS-30` across Windows, macOS, and Linux.

**Deliverables.** Committed `apps/installer` and `apps/daemon` composition roots, named plan tests, and signed `cargo-dist` packages.

**Owner.** Daemon and platform implementers.

**Unblocks.** Demonstrable dogfood milestone: an install resolves against the swarm; `shells/*` and `apps/{desktop,cli,calibration,harness-demo}`; Transaction flow proof on the Base mainnet pilot and Chain_PQ B_freeze migration rehearsal.

### Demonstrable dogfood milestone: an install resolves against the swarm

**Purpose.** Observe the north star (`CT-MERKLE-512-4K-V1` CAS reuse), first-run independence, and install wall-clock on a real dogfood closure with upstream offline.

**Scope.** Execution-only milestone: a second clean identity on a second machine profile installs a First-Finder-ingested closure at registry speed (registering batched requests and prefetching ciphertext), goes offline while the first identity fulfils the grant, and then installs offline over the swarm with the registry unreachable (`AS-29`).

**Entry.** Shared installation coordinator and local daemon composition roots; Swarm transport, peer discovery, storage, and seed-host adapters.

**Exit.** `FF-08` and `AS-11`, `AS-24`, `AS-29`: north-star reuse, closure independence fraction, whole-command wall-clock, and authorization fraction recorded against baseline (`RO-06`).

**Deliverables.** Dogfood swarm-independence measurement record.

**Owner.** Project lead.

**Unblocks.** External cryptographic and legal/export prerequisites closed (dogfood gas per install feeding `RO-01`/`LC-10` relayer pool sizing); Clean-machine acceptance run; empirical parameter tuning ahead of acceptance.

## Onboarding shells, off-read-path services, and downstream calibration/E2E grouping

Terminal composition-root clusters in [technical-requirements.md](technical-requirements.md) (`# Proposed File Tree`), refined in place into flat `<package>/<folder>` rows under `refine` once every folder of their `Entry` milestones has committed module documentation ([roles.md](../agents/process/roles.md)). Unshipped `apps/calibration` (`apps/harness-crypto`) and `apps/harness-demo` (`publish = false`, zero owned application requirements) stand strictly downstream of every application port, concrete, adapter, and plan they drive ([placement.md](../agents/standards/structure/boundaries/placement.md)).

### Onboarding TypeScript shells and desktop/CLI control surfaces

**Purpose.** Ship the two primary developer onboarding shells (`shells/vscode-extension`, `shells/npm-bootstrap`) and the `Tauri 2` desktop and `clap` CLI control surfaces (`apps/desktop`, `apps/cli`) with identical settings, 5-state health (`IC-08`), intact typed error recovery (`XA-04`), and `IC-10` accessibility parity.

**Scope.** Package-role clusters, refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`:
- `shells/vscode-extension` and `shells/npm-bootstrap` (`postinstall`-free `npx chaintorrent` invoking signed `apps/installer`): TypeScript flat child node folders under `src/` (`[folder].ts` carrying `/** @module */` executable spec and implementation, `[folder].interface.test.ts`, `[folder].interface.ts`, `[folder].mock.ts` `/test-support`, `[folder].guard.test.ts`, `[folder].guard.ts`, `[folder].test.ts`, and coverage-guided `[folder].fuzz.ts` omitted from `exports`; [element-files.md](../agents/standards/structure/workplan-structure/element-files.md), [fuzz.md](../agents/standards/testing/scopes/fuzz.md)), explicit subpath `exports`, zero barrels, `unknown` runtime guards, exhaustive `switch` (`never`), intact two-arm `XA-04` unions, `npm audit` / `pnpm audit` (`NF-M13`), and `IC-10` audited views invoking `apps/installer` (`IC-01`) and `XA-02` `ipc-port`.
- `apps/desktop` (`Tauri 2` stable + plain TypeScript flat-folder webview, `IC-10` per-OS accessibility audited) and `apps/cli` (`clap`), exposing `SI-19`/`SI-20` consent & `PCN-CACHE-ONLY-MODE`, `ST-01`–`ST-08` settings (all 6 `ST-02` store roots), `concrete-q17g-pairing-stage` pairing, device admission/revocation, `IW-04`/`IW-05` custody upgrade/recovery, jobs, visible seeding archive, `RO-05` diagnostics, repair, and uninstall over `ipc-port`, `plan-orchestrator`, `settings-catalogue`, and `apps/installer`.

**Entry.** Shared installation coordinator and local daemon composition roots.

**Exit.** `SI-01` (`AS-01`), `SI-02` (`AS-02`), `SI-16`, `SI-19`, `SI-20`, `IC-01`, `IC-04`, `IC-08`, `IC-10`, `RO-05`, `XA-04`, `PR-12`, `ST-01`–`ST-08`, `SW-07`, `NF-M13`, and `AS-28` (settings round-trip and store migration across every surface) across Windows, macOS, and Linux, with both onboarding shells converging on identical post-installation state.

**Deliverables.** Published `shells/{vscode-extension,npm-bootstrap}` on test channels and signed `apps/{desktop,cli}` packages.

**Owner.** Platform implementer.

**Unblocks.** External cryptographic and legal/export prerequisites closed (`IC-10` per-OS accessibility audits); Isolated full-stack E2E scenario runner and observability reconciliation; Clean-machine acceptance run.

### Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration

**Purpose.** Stand up the off-read-path `0-RTT`-rejecting `XA-11` sponsored relayer (spanning `Base` `ERC-4337` and `Chain_PQ` native `LC07`), `CT-CLAIM-VOUCHER-V1` claim-verifier service, non-authoritative `SW-08` project seed host and static site, and zero-network `wasm-bindgen` browser read-path demonstration.

**Scope.** Package-role clusters, refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`:
- `apps/relayer` (`0-RTT`-rejecting `XA-11` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned pure `ML-DSA-87`, orchestrating Stage-1 `Base` `ERC-4337` `adapter-submission-paymaster` and Stage-2 `Chain_PQ` native `LC07` `Sponsorship Envelope` & `QuotaAllowance` `adapter-submission-relayer` plans via `plan-orchestrator` and `submission-port`, enforcing checked-arithmetic `LC-10` global per-window budgets, max liability caps, and per-identity limits while refusing nonzero purchases `RO-01`, `RO-02`).
- `apps/claim-verifier` (`0-RTT`-rejecting `XA-11` TLS 1.3, orchestrating `publisher-proof-port` verification and emitting additive-versioned `CT-CLAIM-VOUCHER-V1` under `concrete-signature-ml-dsa-87` `ctx = "chaintorrent.claim-voucher.v1"` with explicit `voucher_nonce` `X33`, dual-signed on `Base`, against revocable `VerifierKeys` `PC-03`–`PC-07`).
- `apps/seed-host` (`0-RTT`-rejecting `XA-11` TLS 1.3 non-authoritative first seeder and credential-holding asset-scope grantor of the core closure `FF-09` with **zero client dependency `SW-08`**), static education `site` (`LI-01`, `XA-11`), and `apps/wasm-demo` (`wasm-bindgen` browser read-path root over `protocol-products`, `concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-kdf-kmac256`, `concrete-kem-{c12-mp-cat5,c12-mp-cat3,bb1-*}`, `concrete-sidecar-stage`, and `concrete-cipher-aes-256-ctr` against a bundled sample deployment with **zero read-path network, chain, or swarm access**).

**Entry.** Pre-fold DAG orchestrator and unified settings catalogue; Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations; Remaining OS/saga-custody adapters and cryptographic/cipher/delivery thin concrete packages; Swarm transport, peer discovery, storage, and seed-host adapters; Stage-1 Base and Stage-2 Chain_PQ chain adapters and header-sidecar concrete; Host, IPC, CAS, package-host, and upstream ingest adapters; Custody, reader-pairing, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations; Application plan-stage concretes.

**Exit.** `LC-10`, `LC-13`, `LC07`, `RO-01`, `RO-02`, `PC-03`–`PC-07`, `CD-06`, `FF-09`, `SW-08`, `LI-01`, `XA-11`, `NF-R13`, `X33`, `AS-16`, and `AS-27`: budget-capped sponsorship and nonzero-lock refusal across `Base` and `Chain_PQ`; First-Finder-absent multi-version claim and sidecar addition with signature-malleated replay rejected; core-closure grants served with other holders offline and resolution succeeding with `apps/seed-host` unreachable (`SW-08`); and zero-network browser `apps/wasm-demo` execution.

**Deliverables.** Committed `apps/{relayer,claim-verifier,seed-host,wasm-demo}` composition roots, named plan tests, and static `site`.

**Owner.** Relayer and claim-verifier operators with the project lead and daemon implementer.

**Unblocks.** Downstream empirical calibration composition root; Isolated full-stack E2E scenario runner and observability reconciliation; Transaction flow proof on the Base mainnet pilot and Chain_PQ B_freeze migration rehearsal.

### Downstream empirical calibration composition root

**Purpose.** Drive async multi-plan calibration sweeps across classical (`Base` Sepolia) and post-quantum (`Chain_PQ` `0x09`/`0x0A`, feeding `Q15` 3D vector-fee calibration) concrete suites strictly downstream of all application packages and plans, complementing per-folder `bench.rs` microbenchmarks to capture live gas/CPU/timings, confirm piece-group defaults, and emit deterministic JSON release evidence (`CD-07`, `AS-21`).

**Scope.** Package-role cluster `apps/calibration` (`apps/harness-crypto`, `publish = false`, excluded from end-user `cargo-dist` and Tauri installers, owning zero parallel transforms and zero `CR-*` application requirements), refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`.

**Entry.** Shared installation coordinator and local daemon composition roots; Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration.

**Exit.** `CD-07`, `Q15`, and `AS-21`: capsule, envelope, PoP, and proof byte sizes, workspace instrumentation timings across classical and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve`) suites, live `Base` Sepolia gas and `Chain_PQ` `0x03`/`0x06`/`0x08`–`0x0E`/conjunctive `0x10`–`0x19` + `CT-JMT-512` 3D vector-fee benchmarks (`Q15`), and `16 KiB` (classical) / `4 MiB` (post-quantum) piece-group defaults recorded in deterministic JSON release-evidence reports.

**Deliverables.** Committed `apps/calibration` (`apps/harness-crypto`, `publish = false`) and JSON calibration release-evidence reports.

**Owner.** Cryptography implementer; project lead for configured default review.

**Unblocks.** External cryptographic and legal/export prerequisites closed; Isolated full-stack E2E scenario runner and observability reconciliation.

### Isolated full-stack E2E scenario runner and observability reconciliation

**Purpose.** Reconcile direct workspace instrumentation (`RO-03`–`RO-08`), reverse-order drain-to-deadline teardown (`NF-R13`), automated secret scanning (`AS-20`), and reproducible multi-participant fault-injecting E2E scenarios across `Anvil`, `Base` Sepolia, and `Chain_PQ` (`B_freeze` migration included, `XA-05`, `XA-07`) outside package checks ([e2e.md](../agents/standards/testing/scopes/e2e.md)).

**Scope.** Package-role cluster `apps/harness-demo` (`publish = false`, excluded from end-user installers, owning zero application requirements), refined in place into flat `<package>/<folder>` rows by `refine` ahead of `frame`: spawns packaged daemons, shells, and services across `Anvil`, `Base` Sepolia, and `Chain_PQ` (verifying `HARD` `B_freeze` snapshot import `LC09`, `S43`, `R11`, `R13`), driving process/network/disk/reorg faults, `IC-05`/`IC-09` pre-fold refusal fixtures (`AS-17`), negative `R-27` (`S40`/`X31`/`X33`) replay/rotation attempts, Day-1 `bytes64` `pq_key_commitment` & `ML-DSA-87` rotation-guard checks, `SI-20` zero-traffic `PCN-CACHE-ONLY-MODE` (`AS-30`), `RO-04`/`RO-06`/`RO-07`/`RO-08` correlation, active upload/CPU limit, and cold-start reconciliation, and automated secret scanning (`RO-03`, `AS-20`).

**Entry.** Onboarding TypeScript shells and desktop/CLI control surfaces; Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration; Downstream empirical calibration composition root.

**Exit.** `RO-03`–`RO-08`, `XA-03`–`XA-05`, `XA-07`, `NF-R13`, `LC09`, `S43`, `AS-17`, `AS-20`, and `AS-30`: zero secret hits across logs, traces, metrics, storage, exports, or crash dumps, and `AS-01`–`AS-30` runnable unattended on clean ephemeral Windows, macOS, and Linux CI runners.

**Deliverables.** Committed `apps/harness-demo` (`publish = false`), secret-scanner gate, and clean-runner CI E2E workflow.

**Owner.** Test infrastructure and observability implementers.

**Unblocks.** Clean-machine acceptance run.

## Acceptance and release grouping

### External cryptographic and legal/export prerequisites closed

**Purpose.** Close all seven scheduled open-gate prerequisites — external cryptographic review, licensing/legal/export compliance, velocity/budget sign-off, `QRVM` utility-precompile disposition, custody recovery UX, relayer pool sizing, `Chain_PQ` `Q15` vector-fee calibration, and reporting cadence — alongside `XA-08` signing custody, `XA-09` threat modeling, and `IC-10` accessibility audits.

**Scope.** Execution-only release-prerequisite closure ([technical-requirements.md](technical-requirements.md) `# Iteration Notes`, [master-plan.md](master-plan.md) `# Status Summary`):
- External cryptographic audit (`R-03`) across classical (`Base`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84` + `Chain_PQ` `0x03`/`0x06`/`0x08`–`0x0E`/conjunctive `0x10`–`0x19`) suites tracked to typed dispositions; conformance license text and `contentTerms` adopted (`LI-01`); legal review of transferable entitlements and sponsorship plus `AES-256`/lattice/pairing export-compliance confirmation across Windows, macOS, and Linux (`LI-02`).
- Recorded closure of `R-04` staffing/schedule/budget velocity sign-off, pre-work `Chain_PQ` `QRVM` `0x02`/`0x04`/`0x05` utility-precompile disposition, `IW-05` fresh-profile `root` custody recovery UX, `RO-01`/`LC-10` relayer pool funding/sizing & post-MVP subsidy decision, `Q15` `Chain_PQ` 3D vector-fee constants / `StateSlotQuota` deletion-rebate ratio (`99.9%` vs. `99.99%`) / free-path `T3` ceilings prior to `Chain_PQ` mainnet parameter freeze, and pre-release scheduling of the post-release recurring metric reporting cadence (finalized at release once the production dogfood baseline is recorded), plus active Apple/Authenticode/Sigstore keys under `XA-08` custody, `XA-09` supply-chain threat-model statement, and `IC-10` per-OS accessibility audit records.

**Entry.** Demonstrable dogfood milestone: an install resolves against the swarm; Downstream empirical calibration composition root; Onboarding TypeScript shells and desktop/CLI control surfaces.

**Exit.** `LI-01`, `LI-02`, `XA-08`, `XA-09`, `IC-10`, `IW-05`, `RO-01`, and `Q15` recorded with all external audit findings and all seven scheduled open-gate items dispositioned in release evidence.

**Deliverables.** Signed release-evidence disposition records.

**Owner.** Project lead.

**Unblocks.** Transaction flow proof on the Base mainnet pilot and Chain_PQ B_freeze migration rehearsal; Clean-machine acceptance run; Dogfood baseline and signed release.

### Transaction flow proof on the Base mainnet pilot and Chain_PQ B_freeze migration rehearsal

**Purpose.** Prove nonzero primary issuance and secondary resale settlement strictly over the project's already-public open-source dogfood package on Stage-1 `Base` (`LC-03`, `S23`) without exposing confidential content on classical pairings, and rehearse canonical `HARD` `B_freeze` snapshot cutover into Stage-2 `Chain_PQ` genesis (`LC09`, `S43`, `BS26`, `R11`, `R13`).

**Scope.** `adapter-chain-base`'s private EVM Solidity `contracts/evm` deployed to `Base` mainnet; ChainTorrent's already-public open-source package published with mandatory Day-1 `bytes64` `pqKeyCommitment` (`ML-DSA-87` rotation guard `X33`), registry-assigned `deployment_id` (`FF-04`), and dynamic supply (`R10`), priced trivially above gas (`LC-03`); a buyer funded in `Base`'s native payment asset acquires and resells (`LC-11`, `RO-02`), asserting buyer decryption at the declared tier and seller `HARD` memory zeroization (`AS-15`).
From a `HARD`-finalized `Base` `B_freeze` checkpoint, `adapter-chain-pq/b_freeze_importer` extracts and verifies `ML-DSA-87`-anchored state into `Chain_PQ` 512-bit `CT-JMT-512` genesis — asserting offline-holder continuity with zero pre-`B_freeze` action (`R13`), automatic refund of active undelivered `Base` `T2` locks, zero `secp256k1` migration authority (`X33`), and zero swarm ciphertext re-encryption (`R11`) — while confidential third-party paid catalogs remain strictly gated on `Chain_PQ` (`LC-03`, `S23`).

**Entry.** Shared installation coordinator and local daemon composition roots; Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration; External cryptographic and legal/export prerequisites closed.

**Exit.** `LC-03` First Finder pricing and confidential `Base` pricing refused; `LC-05`, `LC-11`, `FF-04`, `CD-02`, `RO-02`, `R10`, and `AS-15` verified end to end on `Base` mainnet; and `LC09`, `S43`, `BS26`, `R11`, `R13`, `X33` `B_freeze` snapshot import verified on `Chain_PQ`.

**Stop criterion.** No priced deployment proceeds before external cryptographic review (`R-03`) and `LI-01`/`LI-02` legal/export closure, and no `Chain_PQ` mainnet parameter freeze proceeds before `Q15` vector-fee calibration closure.

**Deliverables.** `Base` mainnet deployment/settlement and `Chain_PQ` `B_freeze` genesis-import evidence records.

**Owner.** Project lead with the contract implementer and relayer operator.

**Unblocks.** Clean-machine acceptance run; Dogfood baseline and signed release.

### Clean-machine acceptance run

**Purpose.** Prove the full Completion Boundary on clean Windows, macOS, and Linux machines with zero test-only bypasses.

**Scope.** Execution of all thirty acceptance scenarios (`AS-01`–`AS-30`, including `SI-20` zero-traffic `PCN-CACHE-ONLY-MODE` `AS-30` and `0-RTT`-rejecting `XA-11` `0x11ED`/`0x11EC` TLS + pinned `ML-DSA-87` probes) through packaged applications on clean ephemeral Windows, macOS, and Linux machines (`XA-05`), driven by `apps/harness-demo`, with `RO-03`–`RO-08` metrics (including active `RO-07` upload/CPU limits and `RO-08` cold-start), reverse-order drain-to-deadline teardown (`NF-R13`), zero-advisory lockfiles (`NF-M13`), and secret scanning (`AS-20`) reconciled.

**Entry.** Demonstrable dogfood milestone: an install resolves against the swarm; Onboarding TypeScript shells and desktop/CLI control surfaces; Isolated full-stack E2E scenario runner and observability reconciliation; External cryptographic and legal/export prerequisites closed; Transaction flow proof on the Base mainnet pilot and Chain_PQ B_freeze migration rehearsal.

**Exit.** All `AS-01`–`AS-30` scenarios pass, every guardrail (`NF-S01`–`NF-S21`, `NF-P01`–`NF-P11`, `NF-R01`–`NF-R15`, `NF-SC01`–`NF-SC09`, `NF-M01`–`NF-M13`, `NF-C01`–`NF-C10`, `NF-U01`–`NF-U08`) holds, and full requirement-to-proof reconciliation (`CRQ`, `SI`, `IC`, `ST`, `PR`, `EC`, `FF`, `SW`, `LC`, `IW`, `CR`, `CD`, `PC`, `LI`, `RO`, `XA`) is complete.

**Stop criterion.** Any guardrail breach blocks release and cannot be waived by adjusting a target.

**Deliverables.** Clean-machine acceptance and requirement-to-proof reconciliation record.

**Owner.** Project lead.

**Unblocks.** Dogfood baseline and signed release.

### Dogfood baseline and signed release

**Purpose.** Publish signed cross-platform artifacts and open reproducible `Hash-Card`-anchored `Chain_PQ` TCB builds, record the production dogfood baseline, and open the adopting-developer release.

**Scope.** Recording the production dogfood baseline (north-star `CT-MERKLE-512-4K-V1` CAS reuse, strict 5-stage hedged `PR-03` install wall-clock, authorization fraction, state-read latency, `bench.rs` and `apps/calibration` `apps/harness-crypto` baselines, `16 KiB` classical and `4 MiB` PQ piece-group defaults, `IC-09` compatibility statement, `IC-10` accessibility records, and `XA-09` threat-model statement, finalizing the post-release recurring metric reporting cadence), publishing signed `cargo-dist` and Tauri binaries (excluding `publish = false` `apps/{calibration,harness-demo}`), open reproducible `Hash-Card`-anchored `Chain_PQ` runtime artifacts (`LC09`, `BS35`), `shells/vscode-extension`, `shells/npm-bootstrap` (`npx chaintorrent`), and `site` + `apps/wasm-demo`.

**Entry.** Clean-machine acceptance run; External cryptographic and legal/export prerequisites closed; Transaction flow proof on the Base mainnet pilot and Chain_PQ B_freeze migration rehearsal.

**Exit.** Complete release evidence meeting [MVP Application Requirements](../research/MVP%20Application%20Requirements.md)'s Completion Boundary across all supported platforms.

**Deliverables.** Signed public release and complete release-evidence archive.

**Owner.** Project lead.

**Unblocks.** Adopting developer population, Stage-2 `Chain_PQ` confidential paid catalogs (`LC-03`, `S23`), and deferred feature tracks ([private-projects.md](features/private-projects.md)).

# Iteration Semantics

**Resolution decays deliberately and refines in place (`refine` → `frame` → `plan` → `generate` → `validate`).** Source-unit milestones carry complete `<package>/<folder>` paths now and enter `frame` → `plan` directly once any cluster `Entry` milestone is refined (`generate` documenting each folder once cross-referenced folders have committed module documentation, and `implement` building each documented folder once cross-referenced dependency folders are reported done by `orchestrate`'s walk).
Downstream cluster milestones stay at package-role cluster granularity until every folder of their `Entry` milestones has committed module documentation (and every folder producing consumed runtime evidence is done), at which point `refine` expands their clusters in place into flat `<package>/<folder>` rows across [technical-requirements.md](technical-requirements.md), that milestone's `Scope` here, and the regenerated post-`milestone_schema` graph ([chain.md](../agents/standards/planning/planning-documents/chain.md), [roles.md](../agents/process/roles.md)).

**Plan-only states and exclusive commit ownership ([document-walk.md](../agents/standards/planning/planning-documents/document-walk.md), [plan-only.md](../agents/standards/structure/workplan-structure/plan-only.md), [walk.md](../agents/standards/structure/workplan-structure/walk.md), [executable-spec.md](../agents/standards/structure/workplan-structure/executable-spec.md), [commits.md](../agents/standards/structure/workplan-structure/commits.md)).** Validated chain documents await the owner's document commit (`orchestrate-planning` makes zero commits, and only the owner crosses the line between planning and building).
During build execution, `orchestrate` — and **no other agent** — makes every commit once validation and package format, lint, type-check, documentation, dependency-advisory (`NF-M13`), and test checks pass in the unit's worktree with zero errors and zero warnings:
- **Frame commits** hold one `frame` run's plan-only package (build manifest declaring edges, package module root holding package documentation only, and root workspace registration, awaiting `plan`).
- **Plan commits** hold one `plan` run's package root declarations, *declared* plan-only folder module roots holding module-path cross-references only, and plan-only `bench.rs` / `[folder].bench.ts` entries (awaiting `generate`).
- **Planning-document commits** hold the planning documents edited by one `refine`, `correction`, or `planning-correction` run.
- **Documentation commits** hold one *documented* plan-only or amended folder's module documentation after `validate` — carrying cross-references, non-empty `Requirements:` tags, declarative rationale, and, **only where the folder holds a function**, a function branch contract (with **no** branch contract on type- or interface-only folders, awaiting `implement`), or detached `fix` / released `correction` module-documentation updates.
- **Single-folder node commits and coupled revision commits** hold one `validate`-approved built node folder (or the already-built folders revised together under one released `@vN` type/signature correction); CLI flag-level allowances pass only while plan-only folders remain in a package and switch to zero-exemption dead-code, unused-dependency, and zero-advisory checks when the package's last plan-only folder closes.

**Three-ring package anatomy, zero concrete-to-concrete coupling, & `@vN` revisions.** Each `*-port` package builds leaf-to-entry across flat node folders (`declaration` → `error` → cohesive `dyn`-compatible `port` → `acceptance` → `call` → `reconcile` only where irreversible → `test-support` `port_substitute`), while shared-product `boundary-wrappers` (admitted across all rings), fixed canonical-format `canonical-codec` (excluded from workflow orchestrators), and plan-selectable algebraic capabilities (strictly below concretes/adapters) sit in Ring 1.
Each selectable `concrete-*` or `adapter-*` is its own thin package carrying zero production edges to sibling concretes or adapters, imported in production code solely by composition roots (and in concrete/adapter `[dev-dependencies]` test targets only when wiring declared inner in-process concretes; [placement.md](../agents/standards/structure/boundaries/placement.md), [families.md](../agents/standards/families.md)), and obligation amendments on built folders version affected tags (`REQ-ID@vN`, `BRANCH-ID@vN`) in module documentation for `revise` without prose change logs ([workplan-structure.md](../agents/standards/structure/workplan-structure.md)).

**Compile-time dependencies alone order milestones, and discoveries restate in full.** Live network deployments, scheduled `orchestrate` live port-verification runs, coverage-guided fuzz runs, per-folder `bench.rs` baselines, and `apps/calibration` (`apps/harness-crypto`) sweeps execute in the runtime sequence ([system-architecture.md](system-architecture.md), [technical-requirements.md](technical-requirements.md)) and never invert producer-before-consumer build order; discoveries revise planning documents and affected milestone scopes in place as complete, dispositioned restatements rather than deltas ([scope.md](../agents/process/turn/scope.md)).

**Stop criteria and dependency-driven parallelism.** Stop criteria halt progression at the `R-04` cryptographic-concrete velocity/funding gate, the pre-work `0x02`/`0x04`/`0x05` `QRVM` utility-precompile gate, `External cryptographic and legal/export prerequisites closed` / `Transaction flow proof on the Base mainnet pilot and Chain_PQ B_freeze migration rehearsal` (`R-03`, `LI-01`, `LI-02`, `Q15`), and `Clean-machine acceptance run`; independent milestones execute in parallel strictly along acyclic dependency edges.

# Features Context

Every active MVP feature in [feature-spec.md](feature-spec.md) and owner capability in [concept.md](concept.md) (`UC-DEVELOPER`, `UC-PUBLISHER`, `UC-HOLDER`) maps onto the milestones above:
- *Cryptographic primitives, delivery proofs, & empirical calibration (`CRQ-PQ-MODULAR-SUITES`, `CRQ-INDEPENDENT-LOCAL-DECRYPT`, `PCN-LOCAL-DECRYPTION`, `PCN-ANALOG-HOLE`; `CR-01`–`CR-11`, `CD-07`, `Q15`):* `Foundation, shared products, and algebraic capabilities` (`bench.rs`, `+ fuzz`), `Cryptographic and delivery family ports`, `Primary` and `Remaining` cryptographic/cipher/delivery concrete milestones (`bench.rs`), and `Downstream empirical calibration composition root` (`apps/calibration` / `apps/harness-crypto`).
- *Family-port composition, 5-phase DAG fold (`CRQ-PQ-MODULAR-SUITES`, `CRQ-PROTOCOL-EXTENSIBILITY`, `PCN-PROTOCOL-NOT-PLATFORM`; `SI-10`, `IC-05`, `IC-09`, `CD-08`, `NF-R13`), & settings (`ST-01`–`ST-08`, `PCN-CACHE-ONLY-MODE`):* `Multi-family protocol products`, upstream `*-port` `acceptance` folders, `Pre-fold DAG orchestrator and unified settings catalogue`, `Shared installation coordinator and local daemon composition roots`, and `Onboarding TypeScript shells and desktop/CLI control surfaces`.
- *Entitlement ledger, supply/pricing, transferable resale, & batched grant requests across Stage-1 `Base` & Stage-2 `Chain_PQ` (`UC-PUBLISHER`, `UC-HOLDER`, `US-DEV-PAID-PUBLISH`, `US-PUB-SUPPLY-PRICING`, `US-HOLDER-RESELL-TRANSFER`, `CRQ-SUPPLY-AND-PRICING`, `CRQ-PUBLIC-UNREVOCABLE-TRANSFER`, `PCN-PHASED-CHAIN-ROLLOUT`; `LC-01`–`LC-13` including `LC-12`, `FF-04`, `R10`, `LC09`, `S43`):* `Cryptographic and delivery family ports` (`chain-forms-port`), `Ledger, storage, and swarm family ports` (`chain-port/quorum_view`), `Host, CAS, custody, settlement, and application-stage family ports` (`payment-port`, `submission-port`), `Stage-1 Base and Stage-2 Chain_PQ chain adapters and header-sidecar concrete` (`adapter-chain-base`, `adapter-chain-pq`), and `Custody, reader-pairing, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations`.
- *Encrypted swarm, Layer-2 discovery, & Project seed host and site (`UC-DEVELOPER`, `UC-PUBLISHER`, `US-DEV-SWARM-FALLBACK`, `US-PUB-ENCRYPTED-SWARM`, `CRQ-ENCRYPTED-SWARM`, `CRQ-LOCAL-HOST-SWARM-FALLBACK`; `SW-01`–`SW-08`, `FF-09`, `LI-01`, `XA-11`, `BS16`, `BS20`):* `Ledger, storage, and swarm family ports`, `Swarm transport, peer discovery, storage, and seed-host adapters`, and `Sponsored relayer, claim-verifier, project seed host, and browser WebAssembly demonstration` (non-authoritative `apps/seed-host` `SW-08`, static `site`, and zero-read-network `apps/wasm-demo`).
- *Package serving, CAS, encrypted consumption (`consumption-stage`), First Finder escrow, & credential delivery (`delivery-stage`) (`UC-DEVELOPER`, `UC-HOLDER`, `US-DEV-SELF-HOST`, `US-DEV-SWARM-FALLBACK`, `US-HOLDER-INDEPENDENT-DECRYPT`, `CRQ-LOCAL-HOST-SWARM-FALLBACK`, `CRQ-DIRECT-PUBLISH-ESCROW`, `CRQ-INDEPENDENT-LOCAL-DECRYPT`, `PCN-LOCAL-DECRYPTION`, `PCN-ANALOG-HOLE`; `PR-01`–`PR-12`, `EC-01`–`EC-08`, `FF-01`–`FF-09`, `CD-01`–`CD-06`, `CD-08`, `LC-12`):* upstream `*-port` milestones (`consumption-stage-port` and `delivery-stage-port` included), `Host, IPC, CAS, package-host, and upstream ingest adapters`, `Application plan-stage concretes`, `Shared installation coordinator and local daemon composition roots`, and `Demonstrable dogfood milestone: an install resolves against the swarm`.
- *Identity, wallet, custody, & `Q17g` reader pairing (`PCN-KEY-CUSTODY`; `IW-01`–`IW-07`):* `OS and saga-custody family ports`, `Cryptographic and delivery family ports`, `Host, CAS, custody, settlement, and application-stage family ports` (`credential-store-port`, `custody-port`, `pairing-stage-port`, `wallet-port`, `identity-port`), `Custody, reader-pairing, wallet, identity, payment, submission, publisher-proof, and claim-verifier implementations`, `Application plan-stage concretes`, and `Shared installation coordinator and local daemon composition roots`.
- *Self-installing onboarding (`US-DEV-SELF-HOST`, `CRQ-LOCAL-HOST-SWARM-FALLBACK`, `PCN-CACHE-ONLY-MODE`; `SI-01`–`SI-20`, `IC-01`–`IC-10`, `firewall-port`), relaying (`Base` `ERC-4337` & `Chain_PQ` `LC07`, `RO-01`, `RO-02`), publishing/claims (`US-DEV-PAID-PUBLISH`, `CRQ-DIRECT-PUBLISH-ESCROW`; `PC-01`–`PC-07`), direct instrumentation (`RO-03`–`RO-08`), isolated E2E (`XA-05`, `XA-07`), & transaction/migration proof:* their named milestones in `Shared installation coordinator and local daemon composition roots`, `Onboarding shells, off-read-path services, and downstream calibration/E2E`, and `Acceptance and release`.
- *Deferred and architecturally protected seams (outside this active MVP pass per [concept.md](concept.md)):* revocable private repositories and tracked folders ([private-projects.md](features/private-projects.md), `US-PUB-PRIVATE-REVOKE`, `CRQ-PRIVATE-REVOCABLE`), confidential third-party paid catalogs prior to `Chain_PQ` (`LC-03`, `S23`), V2+ website account/rendezvous/remote-head/hosted-instance, Era-2 `PoL + WindowPoSt`, `BS28` Cross-Chain Forex Payment Translator, and the Layer-2 ([network-deferred-requirements.md](../research/network-deferred-requirements.md), `UN-01`–`UN-05.5`) and Layer-3 ([application-deferred-requirements.md](../research/application-deferred-requirements.md), `UA-01`–`UA-08.3`) preservation backlogs.

# Feasibility Insights

From [technical-feasibility.md](technical-feasibility.md): classical (`Base` `$0.00` public-only + public dogfood `LC-03`/`S23` with Day-1 `bytes64` `pq_key_commitment` `X33`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`, `cSHAKE256-512` + `KMAC256` `Keccak-f[1600]`, `CT-MERKLE-512-4K-V1`, `S40` `P-384` hybrids) suites plus first-party `Chain_PQ` (`theQRL/go-qrl` 512-bit `QRVM` + single-slot `CometBFT` `ABCI 2.0` `~1.5–2.0 s` `HARD` Era-1 PoA `N >= 21` `< 1/3` + `HARD` `B_freeze` snapshot migration `LC09`/`S43`/`BS26`/`R11`/`R13`, with `0x01`/`0x07` disabled from genesis `LC01`/`BS27`/`BS29`, pre-work `0x02`/`0x04`/`0x05` disposition gate, and `Q15` vector-fee calibration) are proved, Core-SVP BKZ sized (`E93`), and independently confirmed within `< 5.1%` (`E94`).
Decoupling Stage-1 `$0.00` public-plaintext `Base` (`adapter-chain-base`) from the parallel Stage-2 `Chain_PQ` track (`adapter-chain-pq`, gating confidential paid catalogs `LC-03`/`S23`) eliminates external turnkey-chain blockers (`X27`); initial upstream node-folder completions calibrate velocity against the `R-04` funding gate; `protocol-products` generators and coverage-guided fuzz targets enforce bit-for-bit verifier parity across `adapter-chain-base`, `adapter-chain-pq`, and `concrete-proof-*`; and external cryptographic (`R-03`) plus `LI-01`/`LI-02` legal/export reviews start alongside the upstream family-port grouping.

# Non-Functional Alignment

Security (`NF-S01`–`NF-S21`), performance (`NF-P01`–`NF-P11`), reliability (`NF-R01`–`NF-R15`), scalability (`NF-SC01`–`NF-SC09`), maintainability (`NF-M01`–`NF-M13`), compliance (`NF-C01`–`NF-C10`), and usability (`NF-U01`–`NF-U08`) from [non-functional-requirements.md](non-functional-requirements.md) are proven inside their owning milestones.
Boundary, lifecycle, and advisory controls land as follows: `XA-01` pre-parse size narrowing and coverage-guided fuzzing (`NF-S07` in `canonical-codec`, `protocol-products`, `plan-orchestrator/plan_intake`, `settings-catalogue`, `adapter-ipc-*`, `adapter-package-host-npm`, and `shells/*` `[folder].fuzz.ts`), `NF-R13` 5-phase startup and reverse-order drain-to-deadline teardown flushing instrumentation last (`plan-orchestrator` & `apps/*`), and `NF-M13` zero-advisory lockfile checks (`cargo-deny`, `cargo-audit`, `npm audit` / `pnpm audit` in `Workspace bootstrap` & `shells/*`).
Security and transport controls add `XA-04` intact two-arm errors (`*-port` & all surfaces), `XA-08` artifact-key custody (`Workspace bootstrap`, `Host adapters`, & `apps/installer`), `XA-09` supply-chain controls (`adapter-ipc-*` & `apps/daemon`), `XA-10` bounded backoff (`clock-port`, `adapter-chain-{base,pq}`, & `adapter-transport-rqbit`), and `0-RTT`-rejecting `XA-11` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87` (`adapter-chain-{base,pq}`, `apps/{relayer,claim-verifier,seed-host}`, & `Clean-machine acceptance run`).
`FF-04` state-locked `deployment_id`, `LC-11` delivery-only/reentrancy-guarded transitions, and `NF-S21` `Base → Chain_PQ` `B_freeze` continuity (`LC09`, `S43`, `R11`, `R13`) land in `Stage-1 Base and Stage-2 Chain_PQ chain adapters` & `Transaction flow proof`; `IC-09` compatibility statements in `protocol-products/compatibility_suite`, `plan-orchestrator/fold`, & `Release`; `IC-10` accessibility audits in `shells/vscode-extension`, `apps/desktop`, & `Prerequisites closed`; active `RO-07` upload/CPU enforcement and `RO-08` cold-start in `apps/daemon` & `apps/harness-demo`; `SI-20` disclosures and zero-traffic `PCN-CACHE-ONLY-MODE` in `concrete-install-stage`, `concrete-resolution-stage`, & `apps/{installer,daemon}`; and `LI-01`/`LI-02` in `External cryptographic and legal/export prerequisites closed`.

# Architecture Summary

Registry-assigned `deployment_id` under state lock (`FF-04`), one canonical ciphertext plus one `O(1)` supply-independent sidecar (`R01`) per live parameter set per deployment, and Option C1 universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root` identity decoupled from per-deployment `commitment_scheme_id`.
Dynamic post-registration unbounded bearer entitlement supply (`CRQ-SUPPLY-AND-PRICING`, `R10`, `X19`, `BS36`) spans Stage-1 `$0.00` public-plaintext `Base` (with mandatory Day-1 `bytes64` `pq_key_commitment` anchors `X33`) and Stage-2 first-party `Chain_PQ` (`HARD` `B_freeze` snapshot migration `LC09`/`S43`/`BS26`/`R11`/`R13` gating confidential paid catalogs `LC-03`/`S23`), paired with `LC-11` delivery-verified atomic settlement, local 2-of-3 quorum per-attempt authorization (`XA-06`), and strict 5-stage hedged `PR-03` local npm serving (`SI-20` zero-traffic `PCN-CACHE-ONLY-MODE` included) ending in first-run independence with zero read-path services ([system-architecture.md](system-architecture.md)).

# Services

Single-instance `apps/daemon` (strict 5-stage hedged `PR-03`, `SI-20` zero-traffic `PCN-CACHE-ONLY-MODE`, active `RO-07` upload/CPU limits), `0-RTT`-rejecting `XA-11` `apps/relayer` (`Base` `ERC-4337` & `Chain_PQ` native `LC07`), `0-RTT`-rejecting `XA-11` `CT-CLAIM-VOUCHER-V1` `apps/claim-verifier`, and non-authoritative `SW-08` `apps/seed-host` (zero client dependency) + static `site` + `apps/wasm-demo` (zero read-path network/chain/swarm access).
Ledger and developer runtimes add first-party `Chain_PQ` (`theQRL/go-qrl` 512-bit `QRVM` + single-slot `CometBFT` `ABCI 2.0` `~1.5–2.0 s` `HARD` Era-1 PoA `N >= 21` `< 1/3`, open reproducible `Hash-Card`-anchored TCB `LC09`/`BS35`) and unshipped downstream `apps/calibration` (`apps/harness-crypto`) and `apps/harness-demo` (`publish = false`, zero owned application requirements), each assigned to its milestone above and bounded off the read path alongside protected deferred seams ([private-projects.md](features/private-projects.md), V2 account/rendezvous/remote-head/hosted-instance, `UN-01`–`UN-05.5`, `UA-01`–`UA-08.3`; [system-architecture.md](system-architecture.md)).

# Components

Three inward-pointing package rings mapped from [technical-requirements.md](technical-requirements.md) and [system-architecture.md](system-architecture.md) onto the milestones above:
- Ring 1 holds shared-product (`boundary-wrappers` privately using `zeroize` + `tiny-keccak`, `protocol-products`), fixed canonical-format (`canonical-codec` privately wrapping `alloy-primitives` + `alloy-sol-types`, excluded from workflow orchestrators), and concrete-only plan-selectable algebraic-capability (`lattice-capability`, `pairing-capability`, `hash-to-scalar-capability` with both `cshake256_scalar` and `keccak256_scalar`, `pairing-protocol-capability`) packages;
- Ring 2 holds cohesive `dyn`-compatible `*-port` packages (including all 13 injected OS/process/platform-boundary ports and separated `{pairing,sidecar,consumption,delivery}-stage-port`), `plan-orchestrator`, and `settings-catalogue`; and
- Ring 3 holds separate thin per-identifier `concrete-*` and `adapter-*` packages (zero production concrete-to-concrete edges, including private `adapter-chain-base` `contracts/evm` and `adapter-chain-pq` `contracts/pq`) wired in production code solely at `apps/*` and `shells/*` composition roots (and in concrete/adapter `[dev-dependencies]` test targets only when wiring declared inner in-process concretes), plus static `site`.

# Dependency Resolution

Phase (1) `plan-orchestrator/plan_intake` pre-parse size ceilings, additive schema-version admission, and identifier mapping (`ConfigurationRefusal`) while the composition root runs `plan-orchestrator/declaration_graph` cycle checking (`CompositionRefusal`) and every selected member's `settings` admission (`ConfigurationRefusal`, including zero-setting refusals on `adapter-entropy-os` and `concrete-chain-forms-{evm,pq}`); Phase (2) static declarations plus pre-fold read-only `adapter-chain-{base,pq}` `service_declaration` reads (`ServiceDeclarationRefusal`); and Phase (3) `plan-orchestrator/fold` slot-form, single-use single-consumer, crash-repetition, and `compensable`/`terminal`/`resumable` finality admission (`IC-05`, `IC-09`, `SI-10`).
Phase (4) constructs members deepest-inner-first with holder-scoped least-authority handles ([least-authority.md](../agents/standards/code/dependency-injection/least-authority.md)); Phase (5) starts driving adapters, active health probes (`SI-13`), and reverse-order drain-to-deadline shutdown teardown flushing the direct instrumentation collector last ([composition-root-lifecycle.md](../agents/standards/code/dependency-injection/composition-root-lifecycle.md), `NF-R13`), paired with constructor-injected `AdapterRegistry` bindings (`R-14`) on `Base` and `Chain_PQ` and zero-advisory lockfile admission (`cargo-deny`, `cargo-audit`, `npm audit` / `pnpm audit` `NF-M13`).

# Component Details

Subsystem ownership, trust boundaries, `tokio` concurrency, storage layouts, process/contract APIs, `bytes64` / `uint16` / `20 B` (`Base`) vs. `64 B` (`Chain_PQ` `LC04`) schemas, and the workspace file tree live in [system-architecture.md](system-architecture.md) and [technical-requirements.md](technical-requirements.md); this document adds only their milestone boundaries and entry/exit proofs.

# Integration Requirements

Every verification tier in [master-plan.md](master-plan.md) (`# Test Framework`), [technical-requirements.md](technical-requirements.md) (`# Integration Points`), and [system-architecture.md](system-architecture.md) (`# Integration Points`) is proven by the exit criteria of the milestones above (with zero stage-pair tests and zero `Mock` variants in production identifiers):
- *Product, fuzz, algebraic, cryptographic, chain, & swarm tiers:* `protocol-products` form conformance and coverage-guided `fuzz/fuzz_targets/<folder>.rs` targets ([fuzz.md](../agents/standards/testing/scopes/fuzz.md)); reusable producer/consumer contract runners across cryptographic concretes; private `adapter-chain-base` (`contracts/evm`) and `adapter-chain-pq` (`contracts/pq` + `Chain_PQ` `0x03`/`0x06`/`0x08`–`0x0E`/conjunctive `0x10`–`0x19` with `0x01`/`0x07` disabled `BS29` + `B_freeze` importer `LC09`/`S43`/`BS26`/`R11`/`R13`) parity against `protocol-products` generators; `KMAC256` sidecar wrap/unwrap and pre-decapsulation root checks in `concrete-sidecar-stage`; and data-only locator/peer discovery (`BS16`, `BS20`), `redb` transactions, and Option C1 random Merkle custody challenges (`SW-04`) in `Swarm transport, peer discovery, storage, and seed-host adapters`.
- *Saga custody, daemon, shells, services, calibration, & E2E tiers:* monotonic `FencingToken` leases, `at-rest-cipher-port` single-use custody, additive-versioned data-only outcomes, reverse-topological saga compensation, and background completion across all 13 process/platform-boundary families and `plan-orchestrator`; named plan tests (reverse-order drain-to-deadline teardown `NF-R13` included) in `apps/{installer,daemon,desktop,cli,relayer,claim-verifier,seed-host,wasm-demo}`; TypeScript outer-boundary tests, `[folder].fuzz.ts`, `npm audit` / `pnpm audit` (`NF-M13`), and `IC-10` accessibility audits in `shells/*` and `apps/desktop`; `CD-07`/`Q15`/`AS-21` sweeps in `apps/calibration` (`apps/harness-crypto`); and clean-machine `AS-01`–`AS-30` verification in `apps/harness-demo`.

# Migration Context

Five governed migration paths span the lifecycle across Stage-1 `Base` and Stage-2 first-party `Chain_PQ`:
- **All six store roots and settings (`ST-02`–`ST-04`, `ST-07`, `IC-04`, `SI-17`).** Repointing any of the six store roots executes as a lease-fenced, compensable `plan-orchestrator` saga refusing coinciding roots; additive-versioned `settings-catalogue` documents, reinstall-preserved user overrides (`ST-07`), and signed atomic application updates migrate with reverse-topological rollback.
- **Custody and storage upgrades (`IW-02`, `IW-04`, `IW-05`, `XA-03`).** Additive version-headed custody blobs (`adapter-custody-keyring` over `credential-store-port`) migrate in place under `idempotency-store-port` lease custody, retiring old blobs and wrapping keys **only after re-derived public keys match on-chain `(scheme_id, key_commitment: bytes64)`, `pq_key_commitment`, and envelope-key registrations and held-envelope credential decryption is verified (`IW-04`)** (with fresh-profile `root` recovery preserving or explicitly rotating bindings without silent principal change `IW-05`); `storage-port` migrations preserve additive-versioned tables across upgrades.
- **Parameter sets and compatibility statements (`LC-09`, `IC-09`, `CD-06`).** Cryptographic suites advance via sidecar addition (`concrete-claim-stage` / `concrete-publish-stage`) or successor deployments covering every live parameter set without re-encrypting existing ciphertexts, preserving universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root` identity and retiring a set only when zero live entitlements remain under it.
- **`librqbit` soft-fork overlay (`adapter-transport-rqbit`).** Rebased onto tagged upstream releases on `chaintorrent-overlay` until upstream hooks merge or a calendar-bounded hard-fork trigger fires ([product-requirements.md](product-requirements.md)).
- **Stage-1 `Base` → Stage-2 `Chain_PQ` `HARD` `B_freeze` snapshot cutover (`LC-01`, `LC-03`, `LC09`, `S43`, `BS26`, `R11`, `R13`, `X33`).** Every public-plaintext `Base` identity, publisher, and `CT-CLAIM-VOUCHER-V1` record stores a mandatory Day-1 `bytes64` `pqKeyCommitment` (`ML-DSA-87`, requiring a self-signed `ML-DSA-87` calldata signature on any rotation and conferring **zero** rotation or migration authority on `secp256k1` `X33`).
  At the scheduled (or `Q17a` emergency) `HARD`-finalized cutover block `B_freeze`, `adapter-chain-pq/b_freeze_importer` extracts canonical `asset_root`, append-only alias, parameter-set, entitlement-interval, and `ML-DSA-87`-verified `pq_key_commitment` state into `Chain_PQ` 512-bit `CT-JMT-512` genesis — preserving offline holders with zero pre-`B_freeze` action (`R13`), auto-refunding active undelivered `Base` `T2` payment locks, and requiring zero swarm ciphertext re-encryption (`R11`) — unlocking confidential third-party paid catalogs (`LC-03`, `S23`).
