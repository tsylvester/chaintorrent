# Remove Four Unused Doc-Only Port Dependencies from `settings-catalogue`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/settings-catalogue/src/declaration`, `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/catalogue`, `packages/lifecycle-port/src/declaration`
- **Held paths:** `packages/settings-catalogue/src/declaration`, `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/catalogue`, `packages/lifecycle-port/src/declaration`
- **Raised from:** `packages/settings-catalogue/src/catalogue` (`implement` `e26adce8` discovery on final folder of `settings-catalogue` under whole-package `-D unused-crate-dependencies`; restated against `HEAD` `797bb024` after `node: settings-catalogue/catalogue` landed to resolve `validate-discovery` `99c1ea14`)

## Discovery Finding (Verified on Disk at `HEAD` `797bb024`)

- All five folders of `packages/settings-catalogue/src/` (`declaration`, `error`, `admission`, `document_codec`, and `catalogue`) are now **built** on `HEAD` (`797bb024`), so whole-package checks run with strict `-D unused-crate-dependencies` and zero plan-only exemptions (`docs/agents/standards/structure/workplan-structure/commits.md`, `docs/agents/process/proof/linting-proof/plan-only-allowances.md`).
- Exhaustive verification across every `.rs` file in `packages/settings-catalogue/src/` (`137` files across all five built folders plus `src/lib.rs`) and `packages/settings-catalogue/fuzz/fuzz_targets/{admission,document_codec}.rs` confirms that **exactly four** workspace dependencies declared in `packages/settings-catalogue/Cargo.toml` (`[features] test-support`, `[dependencies]`, and `[dev-dependencies]`) have **zero Rust code usage** anywhere in the package:
  1. `credential-store-port` (`credential_store_port`)
  2. `identity-port` (`identity_port`)
  3. `lifecycle-port` (`lifecycle_port`)
  4. `submission-port` (`submission_port`)
- Every other declared dependency in `packages/settings-catalogue/Cargo.toml` (`24` remaining non-optional `[dependencies]` crates, optional `proptest` gated by `test-support` and used in `mock_generators.rs` / `test_generators_and_fuzz.rs`, and `[dev-dependencies]`-only `telemetry-capture` used in unit tests) has direct non-comment Rust code usage across the built folders.
- The four unused crates appear solely in module-doc intra-doc links (`[`credential_store_port::declaration`]`, `[`identity_port::declaration`]`, `[`lifecycle_port::declaration`]`, `[`submission_port::declaration`]`) inside `packages/settings-catalogue/src/declaration/mod.rs`, `packages/settings-catalogue/src/admission/mod.rs`, and `packages/settings-catalogue/src/catalogue/mod.rs` (`src/error/mod.rs`, `src/document_codec/mod.rs`, `src/lib.rs`, `fuzz/Cargo.toml`, and `fuzz/fuzz_targets/{admission,document_codec}.rs` have zero references).
- Removing `lifecycle-port` from `settings-catalogue` also leaves a stale consumer mention of `` `settings-catalogue` `` on line 3 of `packages/lifecycle-port/src/declaration/mod.rs` (**built**), and leaves stale transitive dependency entries in both root `Cargo.lock` and the standalone fuzz workspace lockfile `packages/settings-catalogue/fuzz/Cargo.lock`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.
  - `docs/planning/dependency-map/workflows-and-composition.md` imports the three composite subgroup exports (`host-service-and-redirect-ports`, `custody-and-identity-ports`, `settlement-and-claim-ports`) for `settings-catalogue/{declaration,admission}` (and `host-service-and-redirect-ports` for `settings-catalogue/catalogue`), without naming any of the four removed ports individually for `settings-catalogue`. Every one of those composite subgroup exports remains actively consumed by `settings-catalogue` in production code (`firewall-port` and `redirect-port`; `custody-port`, `pairing-stage-port`, and `wallet-port`; `payment-port`, `publisher-proof-port`, and `claim-verifier-port`).
  - `docs/planning/dependency-map/{host-service-and-redirect-ports,custody-and-identity-ports,settlement-and-claim-ports,shells-services-and-release,README}.md`, `docs/planning/technical-requirements/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md`, and `docs/planning/milestones/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md` carry no `settings-catalogue` dependency on those four ports (they appear only under `plan-orchestrator/completer`'s `18` irreversible ports).

## Package Build-Manifest, Package-Root, and Lockfile Updates Required

- **`packages/settings-catalogue/Cargo.toml`:** Remove all `12` lines referencing `credential-store-port`, `identity-port`, `lifecycle-port`, and `submission-port`:
  - `[features] test-support`: lines 20 (`"credential-store-port/test-support",`), 24 (`"identity-port/test-support",`), 27 (`"lifecycle-port/test-support",`), and 37 (`"submission-port/test-support",`).
  - `[dependencies]`: lines 50 (`credential-store-port`), 54 (`identity-port`), 57 (`lifecycle-port`), and 69 (`submission-port`).
  - `[dev-dependencies]`: lines 81 (`credential-store-port`), 85 (`identity-port`), 88 (`lifecycle-port`), and 99 (`submission-port`).
- **`packages/settings-catalogue/src/lib.rs` and `packages/settings-catalogue/fuzz/Cargo.toml`:** Leave unchanged (neither file declares or references any of the four removed port crates).
- **Lockfiles (toolchain-rewritten only, never hand-edited per `docs/agents/standards/structure/workplan-structure/commits.md`):**
  - Root `Cargo.lock`: rewritten by Cargo during workspace/package checks on `settings-catalogue` and committed with the correction's documentation commit.
  - `packages/settings-catalogue/fuzz/Cargo.lock`: standalone fuzz workspace (`[workspace] members = ["."]`) currently pins `credential-store-port`, `identity-port`, `lifecycle-port`, and `submission-port` solely as transitive dependencies of `settings-catalogue`. Cargo must resolve `packages/settings-catalogue/fuzz/Cargo.toml` so the toolchain rewrites `packages/settings-catalogue/fuzz/Cargo.lock`, committed alongside root `Cargo.lock`.

## Module-Documentation Updates for Built Folders

Zero types, signatures, constants, `Requirements:` tags, or `BRANCH-*` contracts change in any of the four built folders (`packages/settings-catalogue/src/{declaration,admission,catalogue}` and `packages/lifecycle-port/src/declaration`), requiring **zero `@vN` tag bumps** and **zero `revise` runs**:

1. **`packages/settings-catalogue/src/declaration/mod.rs` (built):**
   - **Line 6:** Remove `[`lifecycle_port::declaration`], [`credential_store_port::declaration`], ` so line 6 reads:
     `//! - Host-service, redirect, CAS, package-host, and ingest ports: [`firewall_port::declaration`], [`redirect_port::declaration`], [`cas_port::declaration`], [`package_host_port::declaration`], and [`ingest_port::declaration`].`
   - **Line 7:** Remove `[`identity_port::declaration`], ` and `[`submission_port::declaration`], ` (and adjust the group label from `Custody, identity, and settlement/claim ports` to `Custody, pairing, wallet, and settlement/claim ports`) so line 7 reads:
     `//! - Custody, pairing, wallet, and settlement/claim ports: [`custody_port::declaration`], [`pairing_stage_port::declaration`], [`wallet_port::declaration`], [`payment_port::declaration`], [`publisher_proof_port::declaration`], and [`claim_verifier_port::declaration`].`
   - **Line 28:** Remove the unused `MIN_LIFECYCLE_DEADLINE_MILLIS`/`MAX_LIFECYCLE_DEADLINE_MILLIS` (`[`lifecycle_port::declaration`]`) and `MIN_SUBMISSION_DEADLINE_MILLIS`/`MAX_SUBMISSION_DEADLINE_MILLIS` (`[`submission_port::declaration`]`) clauses so line 28 reads:
     `//!     - Adapter deadline and retry bounds: `MIN_INGEST_DEADLINE_MILLIS` (`100_u64`), `MAX_INGEST_DEADLINE_MILLIS` (`120_000_u64`), `MAX_INGEST_RETRY_ATTEMPTS` (`5_u8`), `MIN_INGEST_RETRY_BACKOFF_MILLIS` (`25_u64`), and `MAX_INGEST_RETRY_BACKOFF_MILLIS` (`30_000_u64`) from [`ingest_port::declaration`]; and `MIN_CALL_DEADLINE_MILLIS` (`100_u64`), `MAX_CALL_DEADLINE_MILLIS` (`300_000_u64`), and `MAX_RETRY_ATTEMPTS` (`5_u8`) from [`claim_verifier_port::declaration`].`
   - **Line 62:** Replace `RelayerSponsorshipEndpoint` (`SubmissionIdentifier` / `SubmissionFundingMode` in [`submission_port::declaration`]) with `RelayerSponsorshipEndpoint` (value domain `EndpointUrl`, shipped default `ShippedDefaultKind::ProjectRelayerEndpoint`).
   - **Line 66:** Remove `, backed by `CredentialStoreIdentifier` in [`credential_store_port::declaration`] and `IdentityIdentifier` in [`identity_port::declaration`]` so `IdentityCustodyMember` reads `IdentityCustodyMember` (`CustodyIdentifier` in [`custody_port::declaration`]).
   - **Line 72:** Remove `[`lifecycle_port::declaration`], [`submission_port::declaration`], ` so `AdvancedAdapterDeadlinesAndRetries` reads:
     `AdvancedAdapterDeadlinesAndRetries` (aligned with [`claim_verifier_port::declaration`], [`ingest_port::declaration`], [`ipc_port::declaration`], [`platform_paths_port::declaration`], and `SettlementOutcomeRecordVersion` in [`boundary_wrappers::idempotency_primitives`]).

2. **`packages/settings-catalogue/src/admission/mod.rs` (built):**
   - **Line 7:** Remove `[`lifecycle_port::declaration`], [`credential_store_port::declaration`], ` so line 7 reads:
     `//! - Host-service, redirect, CAS, package-host, and ingest ports: [`firewall_port::declaration`], [`redirect_port::declaration`], [`cas_port::declaration`], [`package_host_port::declaration`], and [`ingest_port::declaration`].`
   - **Line 8:** Remove `[`identity_port::declaration`], ` and `[`submission_port::declaration`], ` (and adjust the group label from `Custody, identity, and settlement/claim ports` to `Custody, pairing, wallet, and settlement/claim ports`) so line 8 reads:
     `//! - Custody, pairing, wallet, and settlement/claim ports: [`custody_port::declaration`], [`pairing_stage_port::declaration`], [`wallet_port::declaration`], [`payment_port::declaration`], [`publisher_proof_port::declaration`], and [`claim_verifier_port::declaration`].`
   - **Line 38:** Remove the unused `MIN_LIFECYCLE_DEADLINE_MILLIS`/`MAX_LIFECYCLE_DEADLINE_MILLIS` (`[`lifecycle_port::declaration`]`) and `MIN_SUBMISSION_DEADLINE_MILLIS`/`MAX_SUBMISSION_DEADLINE_MILLIS` (`[`submission_port::declaration`]`) clauses so line 38 reads:
     `//!     - Adapter deadline and retry bounds: `MIN_INGEST_DEADLINE_MILLIS`, `MAX_INGEST_DEADLINE_MILLIS`, `MAX_INGEST_RETRY_ATTEMPTS`, `MIN_INGEST_RETRY_BACKOFF_MILLIS`, and `MAX_INGEST_RETRY_BACKOFF_MILLIS` from [`ingest_port::declaration`]; and `MIN_CALL_DEADLINE_MILLIS`, `MAX_CALL_DEADLINE_MILLIS`, and `MAX_RETRY_ATTEMPTS` from [`claim_verifier_port::declaration`].`
   - **Line 124:** Replace the line with:
     `//!     - `CustodyMember` holds `CustodyIdentifier` ([`custody_port::declaration`]); `PackageHost` settings align with `PackageHostIdentifier` and `PackageNamespaceIdentifier` ([`package_host_port::declaration`]) plus `IngestIdentifier` ([`ingest_port::declaration`]); and `RelayerSponsorshipEndpoint` holds `ValidatedHttpsEndpointUrl` in value domain `EndpointUrl`.`
   - **Line 125:** Remove `, [`lifecycle_port::declaration`], and [`submission_port::declaration`]` so the `AdapterDeadlinesAndRetries` clause reads:
     `and `AdapterDeadlinesAndRetries` enforces declared ceilings aligned with [`claim_verifier_port::declaration`], [`ingest_port::declaration`], and [`ipc_port::declaration`].`

3. **`packages/settings-catalogue/src/catalogue/mod.rs` (built):**
   - **Line 7:** Remove `[`credential_store_port::declaration`], ` and `[`lifecycle_port::declaration`], ` so line 7 reads:
     `//! - Platform-boundary and host-service/redirect port declarations: [`artifact_verifier_port::declaration`], [`firewall_port::declaration`], [`ipc_port::declaration`], [`platform_paths_port::declaration`], and [`redirect_port::declaration`].`
   - **Line 88:** Remove `[`lifecycle_port::declaration`], ` and `, and [`credential_store_port::declaration`]` so line 88 reads:
     `//!     Reversible, lease-fenced `ST-02`/`SI-17` store-root migration plan returned by `PrepareStoreRootMigrationPlan`, aligned with [`firewall_port::declaration`], [`redirect_port::declaration`], and [`artifact_verifier_port::declaration`] metadata.`

4. **`packages/lifecycle-port/src/declaration/mod.rs` (built):**
   - **Line 3:** Remove stale consumer prose `` `settings-catalogue`, `` so line 3 reads:
     `//! This leaf family-declaration and boundary-product folder sits at the root of `lifecycle-port` with zero process-boundary dependencies and owns the closed platform, privilege-scope, single-instance lock, service-operation, and `compensable`/`resumable` finality vocabulary exchanged across `lifecycle-port` sibling folders, the four OS service-lifecycle adapter packages (`adapter-lifecycle-systemd`, `adapter-lifecycle-launchd`, `adapter-lifecycle-windows-service`, `adapter-lifecycle-scheduled-task`), `install-stage-port`, `plan-orchestrator`, `apps/installer`, and `apps/daemon`.`

## Reach and Coupled Revision Set

- **Affected built folders (`4` total, all built on `HEAD` `797bb024`):**
  - `packages/settings-catalogue/src/declaration` (**built**)
  - `packages/settings-catalogue/src/admission` (**built**)
  - `packages/settings-catalogue/src/catalogue` (**built**)
  - `packages/lifecycle-port/src/declaration` (**built**)
- **Affected manifest and lockfiles:**
  - `packages/settings-catalogue/Cargo.toml`
  - `Cargo.lock` (Cargo-rewritten)
  - `packages/settings-catalogue/fuzz/Cargo.lock` (Cargo-rewritten via resolving `packages/settings-catalogue/fuzz/Cargo.toml`)
- **Unaffected sibling folders, upstream ports, peer Ring 2b package, and downstream consumers:**
  - `packages/settings-catalogue/src/{error,document_codec}` (**built**), `packages/settings-catalogue/src/lib.rs`, and `packages/settings-catalogue/fuzz/{Cargo.toml,fuzz_targets/{admission,document_codec}.rs}` have zero references to the four removed ports.
  - `packages/lifecycle-port/src/{error,port,acceptance,call,reconcile,port_substitute}` (**built**) and all built folders of `packages/credential-store-port`, `packages/identity-port`, and `packages/submission-port` have zero references to `settings-catalogue`.
  - `packages/plan-orchestrator` (`error`, `plan_intake`, and `declaration_graph` **built**; `fold`, `saga_runner`, and `completer` **plan-only** on `HEAD`) does not depend on `settings-catalogue` and independently consumes all four port crates directly; unaffected.
  - No downstream built or framed workspace package consumes `settings-catalogue` yet.
- **Coupled revision set:** None (zero code, signature, requirement-tag, branch-tag, or test revisions required; add no `Coupled:` line).
