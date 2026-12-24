# Remove Four Unused Doc-Only Port Dependencies from `settings-catalogue`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/settings-catalogue/src/declaration`, `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/catalogue`
- **Held paths:** `packages/settings-catalogue/src/declaration`, `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/catalogue`
- **Raised from:** `packages/settings-catalogue/src/catalogue` (`implement` `e26adce8` discovery on final folder of `settings-catalogue` under whole-package `-D unused-crate-dependencies`)

## Discovery Finding (Verified on Disk)

- Across all five folders of `packages/settings-catalogue/src/` (`declaration`, `error`, `admission`, `document_codec`, and `catalogue`) and `packages/settings-catalogue/fuzz/fuzz_targets/{admission,document_codec}.rs`, four workspace dependencies declared in `packages/settings-catalogue/Cargo.toml` (`[features] test-support`, `[dependencies]`, and `[dev-dependencies]`) have **zero Rust code usage** anywhere in the crate:
  1. `credential-store-port` (`credential_store_port`)
  2. `identity-port` (`identity_port`)
  3. `lifecycle-port` (`lifecycle_port`)
  4. `submission-port` (`submission_port`)
- They appear solely in doc-comment intra-doc links (`[`credential_store_port::declaration`]`, `[`identity_port::declaration`]`, `[`lifecycle_port::declaration`]`, `[`submission_port::declaration`]`) inside `declaration/mod.rs`, `admission/mod.rs`, and `catalogue/mod.rs` (`error/mod.rs`, `document_codec/mod.rs`, `src/lib.rs`, and `fuzz/Cargo.toml` have zero references).
- Once `catalogue` lands as the final folder of `settings-catalogue`, strict package lint `-D unused-crate-dependencies` fails on those 4 unused crates.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required. `docs/planning/dependency-map/workflows-and-composition.md` imports the three composite subgroup exports (`host-service-and-redirect-ports`, `custody-and-identity-ports`, `settlement-and-claim-ports`), and every one of those subgroup exports remains actively consumed by `settings-catalogue` (`firewall-port` and `redirect-port`; `custody-port`, `pairing-stage-port`, and `wallet-port`; `payment-port`, `publisher-proof-port`, and `claim-verifier-port`).

## Package Build-Manifest and Package-Root Updates Required

- **`packages/settings-catalogue/Cargo.toml`:** Remove all 12 lines referencing `credential-store-port`, `identity-port`, `lifecycle-port`, and `submission-port` across `[features] test-support`, `[dependencies]`, and `[dev-dependencies]`. Leave `packages/settings-catalogue/fuzz/Cargo.toml` and `packages/settings-catalogue/src/lib.rs` unchanged.

## Module-Documentation Updates for Built Folders (`declaration`, `admission`, `catalogue`)

Zero types, signatures, constants, `Requirements:` tags, or `BRANCH-*` contracts change in any folder, so no `@vN` tag bumps and no `revise` runs are required:

1. **`packages/settings-catalogue/src/declaration/mod.rs`:** Remove the doc-only `[`lifecycle_port::declaration`]`, `[`credential_store_port::declaration`]`, `[`identity_port::declaration`]`, and `[`submission_port::declaration`]` cross-references and unused bound prose across lines 6, 7, 28, 62 (`RelayerSponsorshipEndpoint`: value domain `EndpointUrl`, shipped default `ShippedDefaultKind::ProjectRelayerEndpoint`), 66 (`IdentityCustodyMember`: `CustodyIdentifier` in `[`custody_port::declaration`]`), and 72 (`AdvancedAdapterDeadlinesAndRetries`: aligned with `[`claim_verifier_port::declaration`]`, `[`ingest_port::declaration`]`, `[`ipc_port::declaration`]`, `[`platform_paths_port::declaration`]`, and `SettlementOutcomeRecordVersion` in `[`boundary_wrappers::idempotency_primitives`]`).
2. **`packages/settings-catalogue/src/admission/mod.rs`:** Remove the doc-only `[`lifecycle_port::declaration`]`, `[`credential_store_port::declaration`]`, `[`identity_port::declaration`]`, and `[`submission_port::declaration`]` cross-references and unused bound prose across lines 7, 8, 38, 124 (`CustodyMember` holds `CustodyIdentifier` in `[`custody_port::declaration`]`; `RelayerSponsorshipEndpoint` holds `ValidatedHttpsEndpointUrl` in value domain `EndpointUrl`), and 125 (`AdapterDeadlinesAndRetries` enforces declared ceilings aligned with `[`claim_verifier_port::declaration`]`, `[`ingest_port::declaration`]`, and `[`ipc_port::declaration`]`).
3. **`packages/settings-catalogue/src/catalogue/mod.rs`:** Remove the doc-only `[`credential_store_port::declaration`]` and `[`lifecycle_port::declaration`]` cross-references across lines 7 and 88.

## Reach and Coupled Revision Set

- **Affected folders:** `packages/settings-catalogue/src/declaration`, `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/catalogue` (apply after `node: settings-catalogue/catalogue` lands so all 5 folders of `settings-catalogue` are built).
- **Unaffected sibling folders & downstream consumers:** `packages/settings-catalogue/src/{error,document_codec}` (**built**) and `packages/settings-catalogue/fuzz` have zero references; no downstream built folder in the workspace consumes `settings-catalogue` yet.
- **Coupled revision set:** None (zero code or test revisions needed; add no `Coupled:` line).
