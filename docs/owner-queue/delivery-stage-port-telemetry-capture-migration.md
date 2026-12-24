# Migrate `delivery-stage-port/{call,reconcile}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/delivery-stage-port/src/call`, `packages/delivery-stage-port/src/reconcile`
- **Held paths:** `packages/delivery-stage-port/src/call`, `packages/delivery-stage-port/src/reconcile`
- **Raised from:** `packages/delivery-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md` lines 19–21 (`### Import: telemetry-capture`) and lines 42–43 (`delivery-stage-port/call` and `delivery-stage-port/reconcile` Components rows) already declare `telemetry-capture` (`test-support`) on `delivery-stage-port/call` and `delivery-stage-port/reconcile`. All 6 folders of `packages/delivery-stage-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/delivery-stage-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/delivery-stage-port`:**
  1. `packages/delivery-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/delivery-stage-port/src/call` (built):** `src/call/call_dispatch.rs` and `src/call/call_telemetry.rs` emit `"delivery_stage_call"` `INFO` spans and `"delivery_stage_call_completed"` / `"delivery_stage_call_failed"` outcome events across all 5 `call_delivery_stage` branches. `src/call/test.rs` defines local `ScopedTelemetrySubscriber` and `capture_with_telemetry` calling `tracing::subscriber::with_default`, and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.
  3. **`packages/delivery-stage-port/src/reconcile` (built):** `src/reconcile/telemetry.rs` and `src/reconcile/dispatch.rs` emit `"delivery_stage_reconcile"` `INFO` spans, outcome events, and setting-named events (`"timing_policy.lease_duration_millis"` and `"reconcile.admit_crash_repetition_rerun"`) across all 28 `reconcile_delivery_stage` branches. `src/reconcile/test_ports_and_telemetry.rs` defines local `ThreadRoutingCaptureSubscriber`, runs a 256-iteration `yield_now()` warm-up loop, holds `FALLBACK_CAPTURE_LOCK`, calls `set_global_default` / `set_default` / `rebuild_interest_cache()`, wraps capture in `with_captured_telemetry`, omits telemetry assertions on multiple branches, and `src/reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/delivery-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`)

1. **`packages/delivery-stage-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by coupled `revise`).
   - Under `Direct tracing instrumentation and async cancel safety`, specify `#[cfg(test)]` verification of `"delivery_stage_call"` `INFO` spans and `"delivery_stage_call_completed"` / `"delivery_stage_call_failed"` outcome events exclusively via `telemetry_capture::capture::arm` (target `"delivery_stage_port::call"`, bounded `max_records`, zero local subscriber, `with_default`, or harness).
   - Version `Requirements:` tags `CD-01@v2`..`CD-06@v2`, `CD-08@v2`.
   - Version all 5 `call_delivery_stage` branches (`call/mod.rs:88-107`) to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH@v2`, `BRANCH-CALL-EXECUTION-SCOPE-REFUSAL@v2`, `BRANCH-CALL-MEMBER-SUCCESS@v2`, `BRANCH-CALL-MEMBER-ERROR@v2`.

2. **`packages/delivery-stage-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` alongside the existing `#![cfg_attr(any(test, feature = "test-support"), ...)]` line for `idempotency_store_port::port_substitute`.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Under `Direct workspace tracing instrumentation and async cancel safety`, specify `#[cfg(test)]` verification of `"delivery_stage_reconcile"` `INFO` spans, `"timing_policy.lease_duration_millis"` and `"reconcile.admit_crash_repetition_rerun"` setting events, and `"delivery_stage_reconcile completed"` / `"delivery_stage_reconcile failed"` outcome events exclusively via `telemetry_capture::capture::arm` (target `"delivery_stage_port::reconcile"`, bounded `max_records`, zero local subscriber, warm-up loop, `yield_now`, `set_global_default`/`set_default`/`rebuild_interest_cache`, fallback lock, or harness).
   - Version `Requirements:` tags `XA-03@v2`, `CD-01@v2`..`CD-06@v2`.
   - Version all 28 `reconcile_delivery_stage` branches (`reconcile/mod.rs:121-238`) to `@v2`: `BRANCH-RECONCILE-UNSELECTED-DELIVERY-MEMBER@v2`, `BRANCH-RECONCILE-ZERO-START-TIMESTAMP@v2`, `BRANCH-RECONCILE-INCONSISTENT-ADMITTED-FORMS@v2`, `BRANCH-RECONCILE-OWNERSHIP-GUARD-MISSING@v2`, `BRANCH-RECONCILE-EXECUTION-SCOPE-DISALLOWED@v2`, `BRANCH-RECONCILE-EXPECTED-OUTCOME-FORM-INVALID@v2`, `BRANCH-RECONCILE-STORE-PLAN-OPERATION-MISSING@v2`, `BRANCH-RECONCILE-ALREADY-SETTLED-OUTPUTS@v2`, `BRANCH-RECONCILE-ALREADY-SETTLED-OBSERVED-REFUSAL@v2`, `BRANCH-RECONCILE-LIVE-LEASE-HELD@v2`, `BRANCH-RECONCILE-RECORD-ABSENT-IN-STORE@v2`, `BRANCH-RECONCILE-STORE-RESUME-ERROR@v2`, `BRANCH-RECONCILE-INSPECTION-ERROR@v2`, `BRANCH-RECONCILE-SNAPSHOT-OPERATION-OR-TIMESTAMP-DEFECT@v2`, `BRANCH-RECONCILE-SETTLED-BELOW-MINIMUM-TIER-RENEWED@v2`, `BRANCH-RECONCILE-SETTLED-SINGLE-USE-CUSTODY-UNAVAILABLE@v2`, `BRANCH-RECONCILE-SETTLED-SNAPSHOT-NON-CONFORMANT@v2`, `BRANCH-RECONCILE-SETTLED-FROM-EXTERNAL-OBSERVATION@v2`, `BRANCH-RECONCILE-PENDING-LEASE-RENEWED@v2`, `BRANCH-RECONCILE-OBSERVED-REFUSAL-SETTLED@v2`, `BRANCH-RECONCILE-ABSENT-SETTLED-NO-EFFECT@v2`, `BRANCH-RECONCILE-ABSENT-MISSING-DEDUPLICATION-ESCALATED@v2`, `BRANCH-RECONCILE-RERUN-TRANSIENT-OR-CONFLICT-ERROR@v2`, `BRANCH-RECONCILE-RERUN-DEFINITIVE-VALUE-OR-REPLAYED-REFUSAL-SETTLED@v2`, `BRANCH-RECONCILE-RERUN-AMBIGUOUS-OR-POST-EFFECT-ESCALATED@v2`, `BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT@v2`, `BRANCH-RECONCILE-RERUN-SETTLED@v2`, `BRANCH-RECONCILE-STORE-RENEW-OR-SETTLE-ERROR@v2`.

3. **Follow-on coupled `revise` obligations (`{call, reconcile}`):**
   - In `call`: strip `CapturedSpan`, `CapturedEvent`, `CapturedTelemetry`, `FieldMapVisitor`, `ScopedTelemetrySubscriber`, and `capture_with_telemetry` from `src/call/test.rs`; migrate `test_call.rs` and `test_call_outcomes.rs` onto `telemetry_capture::capture::arm`; update out-of-date `Covers:` headers across `call/` unit tests and doctests; remove ``//! Coupled: `crate::reconcile` `` from `call/mod.rs`.
   - In `reconcile`: strip all local subscriber/capture infrastructure from `src/reconcile/test_ports_and_telemetry.rs` and `src/reconcile/test_harness.rs`; migrate all existing telemetry tests and add `telemetry_capture::capture::arm` assertions covering all 28 `@v2` `reconcile_delivery_stage` branches; update out-of-date `Covers:` headers across `reconcile/` unit tests and doctests; remove ``//! Coupled: `crate::call` `` from `reconcile/mod.rs`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/delivery-stage-port/src/call`, `packages/delivery-stage-port/src/reconcile`.
- **Existing downstream folders on disk cross-referencing `delivery_stage_port::{call,reconcile}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`::call`), `packages/plan-orchestrator/src/completer` (`::reconcile`).
- **Unaffected sibling and downstream folders:**
  - **Built:** `packages/delivery-stage-port/src/{declaration,error,port,acceptance}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold`.
- **Coupled revision set:** **Yes** — `{packages/delivery-stage-port/src/call, packages/delivery-stage-port/src/reconcile}` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together so `reconcile/test_ports_and_telemetry.rs`'s `set_global_default` and `call/test.rs`'s `with_default` are removed atomically in the shared unit-test binary.
