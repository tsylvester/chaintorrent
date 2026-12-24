# Migrate `identity-stage-port/{call,reconcile}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/identity-stage-port/src/call`, `packages/identity-stage-port/src/reconcile`
- **Held paths:** `packages/identity-stage-port/src/call`, `packages/identity-stage-port/src/reconcile`
- **Raised from:** `packages/identity-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md` lines 19–21 (`### Import: telemetry-capture`) and lines 48–49 (`identity-stage-port/call` and `identity-stage-port/reconcile` Components rows) already declare `telemetry-capture` (`test-support`) on `identity-stage-port/call` and `identity-stage-port/reconcile`. All 6 folders of `packages/identity-stage-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/identity-stage-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/identity-stage-port`:**
  1. `packages/identity-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/identity-stage-port/src/call` (built):** `src/call/dispatch.rs` emits `"identity_stage_call"` `INFO` spans, `"identity_stage_call_success"` / `"identity_stage_call_error"` outcome events, `"identity_stage_call_bound_refusal"` (`"max_view_age_seconds"` / `"target_adapter_version"`), and `"identity_stage_call_live_lease_conflict"` across all 7 `call_identity_stage` branches with **zero** `telemetry_capture::capture::arm` assertions, and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.
  3. **`packages/identity-stage-port/src/reconcile` (built):** `src/reconcile/telemetry.rs` and `src/reconcile/engine.rs` emit `"identity_stage_reconcile"` `INFO` spans, outcome events, escalation events, and setting-named events (`"max_lapsed_records_per_pass"`, `"timing_policy.lease_duration_millis"`, `"declaration.max_scan_batch_records"`) across all 20 `reconcile_lapsed_identity_stage_leases` branches. `src/reconcile/test_harness.rs` defines local `CapturingTracingSubscriber` and `ThreadRoutingTracingSubscriber`, calls `set_global_default` / `with_default` / `rebuild_interest_cache()` inside `capture_tracing`, omits telemetry assertions on multiple branches, and `src/reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/identity-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`)

1. **`packages/identity-stage-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by coupled `revise`).
   - Under `call_identity_stage` direct `tracing` instrumentation bullets, specify `#[cfg(test)]` verification of `"identity_stage_call"` `INFO` spans, `"identity_stage_call_success"` / `"identity_stage_call_error"` outcome events, `"identity_stage_call_bound_refusal"` (`"max_view_age_seconds"` / `"target_adapter_version"`), and `"identity_stage_call_live_lease_conflict"` exclusively via `telemetry_capture::capture::arm` (target `"identity_stage_port::call"`, bounded `max_records`, zero local subscriber, lock, or harness).
   - Version `Requirements:` tags `IW-01@v2`..`IW-07@v2`, `EC-04@v2`, `LC-13@v2`, `X33@v2`.
   - Version all 7 `call_identity_stage` branches (`call/mod.rs:94-122`) to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-FRESH-OPERATION-INPUT-MISMATCH@v2`, `BRANCH-CALL-FRESH-PLAN-BOUND-VIOLATION@v2`, `BRANCH-CALL-MEMBER-SUCCESS@v2`, `BRANCH-CALL-MEMBER-OUTPUT-MISMATCH@v2`, `BRANCH-CALL-MEMBER-ERROR@v2`, `BRANCH-CALL-MEMBER-LIVE-LEASE-CONFLICT@v2`.

2. **`packages/identity-stage-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` alongside the existing `#![cfg_attr(any(test, feature = "test-support"), ...)]` line for `idempotency_store_port::port_substitute`.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Under `reconcile_lapsed_identity_stage_leases` direct `tracing` instrumentation bullets, specify `#[cfg(test)]` verification of `"identity_stage_reconcile"` `INFO` spans, setting-named events (`"max_lapsed_records_per_pass"`, `"timing_policy.lease_duration_millis"`, `"declaration.max_scan_batch_records"`), escalation `WARN` events, and `INFO`/`WARN` outcome events exclusively via `telemetry_capture::capture::arm` (target `"identity_stage_port::reconcile"`, bounded `max_records`, zero local subscriber, `set_global_default`/`with_default`/`rebuild_interest_cache`, or harness).
   - Version `Requirements:` tags `XA-03@v2`, `IW-01@v2`..`IW-07@v2`, `LC-13@v2`, `X33@v2`.
   - Version all 20 `reconcile_lapsed_identity_stage_leases` branches (`reconcile/mod.rs:104-192`) to `@v2`: `BRANCH-RECONCILE-UNSELECTED-MEMBER@v2`, `BRANCH-RECONCILE-DECLARATION-IDENTIFIER-MISMATCH@v2`, `BRANCH-RECONCILE-COMPOSITION-REFUSED@v2`, `BRANCH-RECONCILE-OPERATION-NOT-IRREVERSIBLE@v2`, `BRANCH-RECONCILE-INVALID-SCAN-BATCH-LIMIT@v2`, `BRANCH-RECONCILE-EXECUTION-TIMESTAMP-ZERO@v2`, `BRANCH-RECONCILE-RESUME-CURSOR-SCOPE-INVALID@v2`, `BRANCH-RECONCILE-INVALID-RECORD-FILTER@v2`, `BRANCH-RECONCILE-STORE-LIST-FAILED@v2`, `BRANCH-RECONCILE-STORE-OUTPUT-PROTOCOL-VIOLATION@v2`, `BRANCH-RECONCILE-EMPTY-BATCH@v2`, `BRANCH-RECONCILE-ENTRY-UNEXPECTED-SAGA-OR-INVALID-KEY@v2`, `BRANCH-RECONCILE-ENTRY-CUSTODY-OR-DEDUP-POLICY-VIOLATION@v2`, `BRANCH-RECONCILE-ENTRY-SETTLED-OUTPUT@v2`, `BRANCH-RECONCILE-ENTRY-OUTPUT-MISMATCH-ESCALATION@v2`, `BRANCH-RECONCILE-ENTRY-SETTLED-OBSERVED-FAILURE@v2`, `BRANCH-RECONCILE-ENTRY-SETTLED-ALREADY-CLAIMED@v2`, `BRANCH-RECONCILE-ENTRY-DEFERRED-LIVE-LEASE-CONFLICT@v2`, `BRANCH-RECONCILE-ENTRY-PORT-ERROR-ESCALATION@v2`, `BRANCH-RECONCILE-BATCH-COMPLETE@v2`.

3. **Follow-on coupled `revise` obligations (`{call, reconcile}`):**
   - In `reconcile`: strip all local subscriber/capture infrastructure from `src/reconcile/test_harness.rs`; migrate all existing telemetry tests and add `telemetry_capture::capture::arm` assertions covering all 20 `@v2` `reconcile_lapsed_identity_stage_leases` branches; update out-of-date `Covers:` headers across `reconcile/` unit tests and doctests; remove ``//! Coupled: `crate::call` `` from `reconcile/mod.rs`.
   - In `call`: add `telemetry_capture::capture::arm` assertions covering all 7 `@v2` `call_identity_stage` branches; update out-of-date `Covers:` headers across `call/` unit tests and doctests; remove ``//! Coupled: `crate::reconcile` `` from `call/mod.rs`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/identity-stage-port/src/call`, `packages/identity-stage-port/src/reconcile`.
- **Existing downstream folders on disk cross-referencing `identity_stage_port::{call,reconcile}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`::call`), `packages/plan-orchestrator/src/completer` (`::reconcile`).
- **Unaffected sibling and downstream folders:**
  - **Built:** `packages/identity-stage-port/src/{declaration,error,port,acceptance}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold`.
- **Coupled revision set:** **Yes** — `{packages/identity-stage-port/src/call, packages/identity-stage-port/src/reconcile}` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together so `reconcile/test_harness.rs`'s `set_global_default` is removed atomically when both folders arm `telemetry_capture::capture::arm` in the shared unit-test binary.
