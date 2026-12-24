# Migrate `storage-port/{call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/storage-port/src/call`, `packages/storage-port/src/port_substitute`
- **Held paths:** `packages/storage-port/src/call`, `packages/storage-port/src/port_substitute`
- **Raised from:** `packages/storage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/ledger-and-swarm-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/ledger-and-swarm-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `storage-port/call` and `storage-port/port_substitute` (`XA-03`; `RO-04`, `RO-05`, `XA-07` belong to `telemetry-capture` per `docs/planning/technical-requirements.md` line 64). All 6 folders of `packages/storage-port` are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing` and require zero edits), and `packages/storage-port/Cargo.toml` has zero unused crate dependencies.
## Defects verified across `packages/storage-port`

1. `packages/storage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
2. **`packages/storage-port/src/call` (built):** `src/call/test_telemetry.rs` defines a local `ThreadRoutingSubscriber` (together with `CapturedField`, `CapturedSpan`, `CapturedEvent`, `FieldCollector`, `CapturedTelemetry`, `GLOBAL_SUBSCRIBER_INSTALLED`, `NEXT_SPAN_ID`, `THREAD_TELEMETRY`, and `TelemetryScopeGuard`), calls `set_global_default` / `set_default` / `rebuild_interest_cache()`, and wraps capture in `with_captured_telemetry` (`test_call.rs`, `test_call_dispatch.rs`), `test_call_resume.rs` lacks telemetry capture on `BRANCH-CALL-RESUME-BY-KEY-REFUSED`, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
3. **`packages/storage-port/src/port_substitute` (built):** `<InMemoryStoragePort as IStoragePort>::invoke` (`src/port_substitute/substitute.rs:216-248`) instruments all 18 `invoke` branches (`src/port_substitute/mod.rs:70-151`) inside the `storage_port.in_memory_substitute.invoke` span and unconditionally calls `emit_substitute_telemetry` (`src/port_substitute/substitute_helpers.rs:319-387`) emitting outcome events and setting-named bound-reached events (`"max_batch_operations"`, `"budget_domain_quota"`) with zero `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/storage-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `port_substitute`)

1. **`packages/storage-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `Obligation proof surface`, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` targeting `"storage_port::call"` with bounded `max_records` and zero local subscriber or harness.
   - Version `XA-03@v2` -> `XA-03@v3`.
   - Version all 5 `call_storage` branches to `@v2` (`BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-FRESH-RECEIPT-ACCEPTANCE-REFUSED@v2`, `BRANCH-CALL-RESUME-BY-KEY-REFUSED@v2`, `BRANCH-CALL-PORT-ERROR-SURFACED-INTACT@v2`, `BRANCH-CALL-PORT-SUCCESS@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

2. **`packages/storage-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `Obligation proof surface`, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` targeting `"storage_port::port_substitute"` with bounded `max_records`.
   - Version `XA-03` -> `XA-03@v2`.
   - Version all **18** `<InMemoryStoragePort as IStoragePort>::invoke` telemetry-emitting branches (`src/port_substitute/mod.rs:70-151`, every one executing inside `storage_port.in_memory_substitute.invoke` and calling `emit_substitute_telemetry`) to `@v2`, documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`:
     1. `BRANCH-INVOKE-FRESH-RECEIPT-ACCEPTANCE-REFUSED@v2`
     2. `BRANCH-INVOKE-RESUME-BY-KEY-ACCEPTANCE-REFUSED@v2`
     3. `BRANCH-INVOKE-OUTER-EDGE-PRE-CUSTODY-FAILURE@v2`
     4. `BRANCH-INVOKE-DECODE-OR-PRE-CUSTODY-VALIDATION-REFUSED@v2`
     5. `BRANCH-INVOKE-READ-SNAPSHOT-ISOLATED-SUCCESS@v2`
     6. `BRANCH-INVOKE-VERIFY-CHECKPOINT@v2`
     7. `BRANCH-INVOKE-IDEMPOTENCY-KEY-PAYLOAD-MISMATCH@v2`
     8. `BRANCH-INVOKE-ALREADY-CLAIMED-SINGLE-USE-OUTPUT@v2`
     9. `BRANCH-INVOKE-SETTLED-REPLAY-FAILURE@v2`
     10. `BRANCH-INVOKE-SETTLED-REPLAY-OUTPUT@v2`
     11. `BRANCH-INVOKE-IN-FLIGHT-LIVE-LEASE-CONFLICT@v2`
     12. `BRANCH-INVOKE-UNKNOWN-RESUME-BY-KEY-OR-SUPERSEDED-FENCING-TOKEN@v2`
     13. `BRANCH-INVOKE-BUDGET-DOMAIN-QUOTA-REFUSED@v2`
     14. `BRANCH-INVOKE-TRANSACTION-OR-CHECKPOINT-CONFLICT-ROLLBACK@v2`
     15. `BRANCH-INVOKE-SIMULATED-CRASH-BEFORE-COMMIT-ROLLBACK@v2`
     16. `BRANCH-INVOKE-SIMULATED-AMBIGUOUS-IN-FLIGHT-CRASH@v2`
     17. `BRANCH-INVOKE-ATOMIC-TRANSACTION-COMMIT-AND-POST-COMMIT-OUTCOME@v2`
     18. `BRANCH-INVOKE-MUTATING-CHECKPOINT-COMMIT-RESTORE-AND-MIGRATION@v2`

3. **Follow-on `revise` obligations (`call`, then `port_substitute`):**
   - In `call`:
     - In `packages/storage-port/src/call/test_telemetry.rs`, remove **all** local capture types, statics, imports, and doc comments — specifically `CapturedField`, `CapturedSpan`, `CapturedEvent`, `FieldCollector` (and its `Visit` impl), `CapturedTelemetry` (and its `rendered_summary` impl), `GLOBAL_SUBSCRIBER_INSTALLED`, `NEXT_SPAN_ID`, `THREAD_TELEMETRY`, `TelemetryScopeGuard` (and its `Drop` impl), `ThreadRoutingSubscriber` (and its `Subscriber` impl), `with_captured_telemetry`, all `tracing::*` imports (`tracing::field::{Field, Visit}`, `tracing::span::{Attributes, Id, Record}`, `tracing::subscriber::Interest`, `tracing::{Dispatch, Event, Metadata, Subscriber}`), the now-unused `std` imports (`std::cell::RefCell`, `std::fmt::Debug`, `std::sync::OnceLock`, `std::sync::atomic::{AtomicU64, Ordering}`), and the local-collector doc comment — retaining only `QueueStoragePort` and `poll_ready` so zero `-D dead_code` or unused-import warnings remain.
     - Migrate `test_call.rs`, `test_call_dispatch.rs`, and `test_call_resume.rs` onto `telemetry_capture::capture::arm` (including adding capture assertions on `BRANCH-CALL-RESUME-BY-KEY-REFUSED@v2`).
     - Update all out-of-date `Covers:` headers across `call/` unit tests and doctests (`deps_and_call.rs`, `interface.rs`, `test.rs`, `test_call.rs`, `test_call_dispatch.rs`, `test_call_resume.rs`, `test_consumer_contract.rs`, `test_producer_contract.rs`) to `XA-03@v3` and the 5 `@v2` `call_storage` branch tags.
   - In `port_substitute`:
     - Add `telemetry_capture::capture::arm` assertions targeting `"storage_port::port_substitute"` covering **all 18** `@v2` `invoke` branches (asserting `storage_port.in_memory_substitute.invoke` span fields, structured outcome events, and setting-named bound-reached events `"max_batch_operations"` and `"budget_domain_quota"`).
     - Update all out-of-date `Covers:` headers across `port_substitute/` unit tests and doctests (`interface.rs`, `interface_contract.rs`, `test.rs`, `test_diagnostics_and_new.rs`, `test_invoke_refusals.rs`, `test_invoke_validation.rs`, `test_invoke_state_machine.rs`, `test_invoke_idempotency.rs`, `test_invoke_crash_and_commit.rs`, `test_invoke_commit_retention.rs`, `test_checkpoint_migration.rs`, `test_port_contract.rs`, `test_port_contract_runner.rs`) from `XA-03` -> `XA-03@v2` and all 18 `BRANCH-INVOKE-*` tags -> `@v2`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/storage-port/src/call`, `packages/storage-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `storage_port::call` or `storage_port::port_substitute` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - `packages/settings-catalogue/src/catalogue` (**plan-only on `HEAD`**, `mod.rs` only; cross-references `storage_port::{declaration,error,port,acceptance,call,port_substitute}`).
  - `packages/plan-orchestrator/src/saga_runner` (**plan-only on `HEAD`**, `mod.rs` only; cross-references `storage_port::{declaration,error,port,acceptance,call}`).
- **Unaffected sibling & downstream folders on disk (zero `storage_port::call` or `storage_port::port_substitute` references):**
  - **Built sibling folders:** `packages/storage-port/src/{declaration,error,port,acceptance}` (emit zero `tracing`, require zero edits).
  - **Built downstream folders:** `packages/settings-catalogue/src/error` (references `storage_port::{declaration,error}` only), `packages/settings-catalogue/src/{declaration,admission,document_codec}` (zero direct `storage_port::*` cross-references), `packages/plan-orchestrator/src/plan_intake` (references `storage_port::declaration` only), and `packages/plan-orchestrator/src/error` (zero `storage_port::*` cross-references).
  - **Plan-only downstream folders on `HEAD`:** `packages/plan-orchestrator/src/declaration_graph` (cross-references `storage_port::declaration` only), `packages/plan-orchestrator/src/fold` (cross-references `storage_port::{declaration,acceptance}` only), and `packages/plan-orchestrator/src/completer` (zero `storage_port::*` cross-references).
- **Planned downstream adapter packages not yet framed on disk (`packages/`):** `adapter-storage-redb` (`docs/planning/dependency-map/swarm-and-storage-adapters.md:73-76`), `adapter-seed-host-owned` (`docs/planning/dependency-map/swarm-and-storage-adapters.md:98-101`), `adapter-cas-filesystem`, and `adapter-package-host-npm` (`docs/planning/dependency-map/host-custody-and-submission-adapters.md`).
- **Coupled revision set:** None (`port_substitute` has zero local `tracing::Subscriber`, and `call` revises ahead of `port_substitute` in dependency order; add no `Coupled:` line).
