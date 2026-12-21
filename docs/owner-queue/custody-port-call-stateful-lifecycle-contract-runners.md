# Proposed correction: thread provisioned custody state across `run_custody_producer_contract` and `run_custody_consumer_contract` in `packages/custody-port/src/call`

- **Kind:** proposed correction
- **Source:** `corr-custody-call` (`40796d32-d147-43a6-9c9c-6dde362fbf3b`, `correction` on discovery report from `implement` `44c9a56b` for built folder `packages/custody-port/src/call`):

  > ## Proposed Planning Update
  >
  > ### 1. Planning documents (`docs/planning`) and research areas (`docs/research`)
  > - **`docs/planning`:** No edits required. `docs/planning/dependency-map/custody-and-identity-ports.md`, `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md`, `docs/planning/milestones/host-cas-custody-settlement-and-application-stage-family-ports.md`, `docs/planning/product-requirements.md`, and `docs/planning/system-architecture.md` already specify stateful custody enforcement (`IW-02`, `IW-04`, `IW-05`, `CR-07`) and assign reusable `test-support` producer and consumer contract runners to `custody-port/call`.
  > - **`docs/research`:** No changes required.
  >
  > ### 2. Package build manifests and package roots
  > - **`packages/custody-port/Cargo.toml`:** No dependency or feature additions required.
  > - **`packages/custody-port/src/lib.rs`:** No package-root declaration changes required.
  >
  > ### 3. Named built folder: `packages/custody-port/src/call` (`packages/custody-port/src/call/mod.rs`)
  > - **Cross-references:** Unchanged (`[`crate::declaration`]`, `[`crate::error`]`, `[`crate::port`]`, `[`crate::acceptance`]`, `[`boundary_wrappers::secret_wrapper`]`, `[`boundary_wrappers::single_use_wrapper`]`, `[`boundary_wrappers::idempotency_primitives`]`, `[`protocol_products::deployment_identity`]`, `[`protocol_products::key_commitment`]`, `[`protocol_products::credential_forms`]`, and `[`protocol_products::envelope_and_pop_forms`]`).
  > - **Public types, builders, mocks, and function signatures:** Unchanged (`call_custody`, `run_custody_producer_contract`, `run_custody_consumer_contract`, and all `CustodyProducerContract*` / `CustodyConsumerContract*` types retain their exact signatures).
  > - **Declarative rationale addition (in the module header alongside the `call_custody` rationale):**
  >   - State that `run_custody_producer_contract` and `run_custody_consumer_contract` thread active provisioned custody state across per-role lifecycle steps, execute full `PurgeRevokedDeviceCustody` (`entitlement_scope_filter: None`) ahead of fresh-profile `RecoverRootFromHolderSeed` and between seeded passes (where supported), and assign a distinct `StageIdempotencyKey` to every generated invocation because every compliant stateful `ICustodyPort` (`port_substitute` and `adapter-custody-keyring`) refuses reads of unprovisioned records, upgrades carrying unprovisioned commitments, public keys, or headers, finalization of unstaged headers, conflicting `PreserveBindings` root recovery, and conflicting idempotency-key reuse (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
  > - **`Requirements:` tags (replace in place):**
  >   - `IW-02@v2`
  >   - `IW-04@v2`
  >   - `IW-05@v2`
  >   - `CR-07@v2`
  > - **Branch contract updates (in `packages/custody-port/src/call/mod.rs`; all other branch tags unchanged):**
  >   - `BRANCH-PRODUCER-CONTRACT-CALL-OR-ACCEPTANCE-FAILURE` → `BRANCH-PRODUCER-CONTRACT-CALL-OR-ACCEPTANCE-FAILURE@v2`
  >   - `BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS` → `BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS@v2` (per seeded pass and supported `DeviceRole`, sequences `ProvisionRootAuthority` -> `ProvisionDeviceAndEnvelopeSecrets` -> `StoreErasedRzIssuanceSecret` -> `PersistEntitlementEnvelope` -> `ReadCustodiedMaterial` strictly over active provisioned records -> `VerifyAndStageInPlaceUpgrade` threading active commitments/keys/headers/held envelopes -> `FinalizeVerifiedUpgrade` threading returned staged/superseded headers -> full `PurgeRevokedDeviceCustody` ahead of fresh-profile `RecoverRootFromHolderSeed` -> end-of-pass `PurgeRevokedDeviceCustody`, with standalone declaration-valid fallback only when provisioning/storage/recovery operations are unsupported for that role, and distinct per-call `StageIdempotencyKey`s)
  >   - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILURE` → `BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILURE@v2`
  >   - `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS` → `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS@v2` (applies the same per-role stateful lifecycle sequencing and between-pass `PurgeRevokedDeviceCustody` cleanup across seeded `AcceptValid` passes, threads live provisioned custody into every at-bound `AcceptValid` boundary check including 256-envelope `VerifyAndStageInPlaceUpgrade`, pre-purged 256-envelope `RecoverRootFromHolderSeed`, staged `FinalizeVerifiedUpgrade`, and active `PurgeRevokedDeviceCustody`, and assigns distinct per-call `StageIdempotencyKey`s)
  >
  > ### 4. Coupled revision set & cross-referenced folders
  > - **Coupled revision set:** **No** (single-folder revision of `packages/custody-port/src/call`; zero public types, fields, variants, or function signatures change, so no `Coupled:` line is added).
  > - **Cross-referenced folder (`packages/custody-port/src/port_substitute`):** No edits required to `packages/custody-port/src/port_substitute/mod.rs`; receives cross-reference validation once `documentation: custody-port/call` lands and resumes `implement` once `node: custody-port/call` `@v2` revision lands.

- **Blocks:** `packages/custody-port/src/call` (revision), `packages/custody-port/src/port_substitute` (`implement`)
- **Status:** `released`
- **Resolution:** approved and released by owner to apply stateful lifecycle threading (`IW-02@v2`, `IW-04@v2`, `IW-05@v2`, `CR-07@v2` and `@v2` producer/consumer contract branch tags) to `packages/custody-port/src/call`.
