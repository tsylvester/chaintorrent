# Migrate `publish-stage-port/{call,reconcile}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/publish-stage-port/src/call`, `packages/publish-stage-port/src/reconcile`
- **Held paths:** `packages/publish-stage-port/src/call`, `packages/publish-stage-port/src/reconcile`
- **Raised from:** `packages/publish-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/resolution-install-and-publish-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/resolution-install-and-publish-stage-ports.md` lines 19–21 (`### Import: telemetry-capture`) and lines 49–50 (`publish-stage-port/call` and `publish-stage-port/reconcile` Components rows) already declare `telemetry-capture` (`test-support`) on `publish-stage-port/call` and `publish-stage-port/reconcile`. All 6 folders of `packages/publish-stage-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/publish-stage-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/publish-stage-port`:**
  1. `packages/publish-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/publish-stage-port/src/call` (built):** `src/call/call_methods.rs` and `src/call/call_telemetry.rs` emit `"publish_stage_port.call"` `INFO` spans and `INFO`/`WARN` outcome events across all 9 `call_publish_stage` branches with **zero** `telemetry_capture::capture::arm` assertions, and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.
  3. **`packages/publish-stage-port/src/reconcile` (built):** `src/reconcile/telemetry.rs` and `src/reconcile/dispatch.rs` emit `"publish_stage_reconcile"` `INFO` spans, `"timing_policy.lease_duration_millis"` `INFO` events, and `INFO`/`WARN` outcome events across all 21 `reconcile_publish_stage` branches. `src/reconcile/test_telemetry.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, holds `TELEMETRY_LOCK` and `ANCHOR`, calls `set_global_default(IdleInterestSubscriber)`, executes a warm-up call in `ensure_telemetry_anchor()`, wraps capture in `with_captured_telemetry`, omits telemetry assertions on branches in `test_store_resume_failures.rs` and `test_settle_errors.rs`, and `src/reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/publish-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`)

1. **`packages/publish-stage-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by coupled `revise`).
   - Document `call_publish_stage`'s direct `tracing` instrumentation (`"publish_stage_port.call"` `INFO` span and `INFO`/`WARN` outcome events) and specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` (target `"publish_stage_port::call"`, bounded `max_records`, zero local subscriber, lock, or harness).
   - Version `Requirements:` tags `CR-05@v2`, `FF-09@v2`, `LC-03@v2`, `LI-01@v2`, `PC-01@v2`, `PC-02@v2`, `PC-03@v2`, `R10@v2`.
   - Version all 9 `call_publish_stage` branches (`call/mod.rs:64-109`) to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-COMPOSITION-REFUSED@v2`, `BRANCH-CALL-DISPATCH-RESUME-BY-KEY@v2`, `BRANCH-CALL-FRESH-OPERATION-MISMATCH@v2`, `BRANCH-CALL-FRESH-DERIVE-KEYS-SLOT-REFUSED@v2`, `BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v2`, `BRANCH-CALL-FRESH-BOOTSTRAP-CLOSURE-SLOT-REFUSED@v2`, `BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v2`, `BRANCH-CALL-DISPATCH-FRESH@v2`.

2. **`packages/publish-stage-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` alongside the existing `#![cfg_attr(any(test, feature = "test-support"), ...)]` line for `idempotency_store_port::port_substitute`.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Under `reconcile_publish_stage`, specify `#[cfg(test)]` verification of `"publish_stage_reconcile"` `INFO` spans, `"timing_policy.lease_duration_millis"` `INFO` events, and `INFO`/`WARN` outcome events exclusively via `telemetry_capture::capture::arm` (target `"publish_stage_port::reconcile"`, bounded `max_records`, zero local subscriber, warm-up call, `set_global_default`/`with_default`, serialization lock, or harness).
   - Version `Requirements:` tags `FF-09@v2`, `PC-01@v2`, `PC-02@v2`, `PC-03@v2`, `XA-03@v2`.
   - Version all 21 `reconcile_publish_stage` branches (`reconcile/mod.rs:73-163`) to `@v2`: `BRANCH-RECONCILE-UNSELECTED-IDENTIFIER@v2`, `BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2`, `BRANCH-RECONCILE-STORE-LIVE-LEASE-CONFLICT@v2`, `BRANCH-RECONCILE-STORE-KEY-PAYLOAD-MISMATCH@v2`, `BRANCH-RECONCILE-STORE-REPLAYED-FAILURE@v2`, `BRANCH-RECONCILE-STORE-RESUME-FAILURE@v2`, `BRANCH-RECONCILE-STORE-UNEXPECTED-RESUME-OUTPUT@v2`, `BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY@v2`, `BRANCH-RECONCILE-OBSERVE-ERROR@v2`, `BRANCH-RECONCILE-OBSERVED-OUTPUT-OPERATION-MISMATCH@v2`, `BRANCH-RECONCILE-OBSERVED-OUTPUT-ENVELOPE-INVALID@v2`, `BRANCH-RECONCILE-OBSERVED-OUTPUT-SETTLED@v2`, `BRANCH-RECONCILE-OBSERVED-REFUSAL-ENVELOPE-INVALID@v2`, `BRANCH-RECONCILE-OBSERVED-DEFINITIVE-REFUSAL-SETTLED@v2`, `BRANCH-RECONCILE-SETTLE-STORE-FAILURE@v2`, `BRANCH-RECONCILE-STORE-UNEXPECTED-SETTLE-OUTPUT@v2`, `BRANCH-RECONCILE-REEXECUTE-ERROR@v2`, `BRANCH-RECONCILE-REEXECUTE-OUTPUT-INVALID@v2`, `BRANCH-RECONCILE-REEXECUTE-SETTLED-BY-PORT@v2`, `BRANCH-RECONCILE-REEXECUTE-SETTLED-BY-RECONCILE@v2`, `BRANCH-RECONCILE-INDETERMINATE-ESCALATION@v2`.

3. **Follow-on coupled `revise` obligations (`{call, reconcile}`):**
   - In `reconcile`: delete `src/reconcile/test_telemetry.rs` and remove `#[cfg(test)] mod test_telemetry;` from `reconcile/mod.rs`; migrate all existing telemetry tests and add `telemetry_capture::capture::arm` assertions covering all 21 `@v2` `reconcile_publish_stage` branches; update out-of-date `Covers:` headers across `reconcile/` unit tests and doctests; remove ``//! Coupled: `crate::call` `` from `reconcile/mod.rs`.
   - In `call`: add `telemetry_capture::capture::arm` assertions covering all 9 `@v2` `call_publish_stage` branches; update out-of-date `Covers:` headers across `call/` unit tests and doctests; remove ``//! Coupled: `crate::reconcile` `` from `call/mod.rs`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/publish-stage-port/src/call`, `packages/publish-stage-port/src/reconcile`.
- **Existing downstream folders on disk cross-referencing `publish_stage_port::{call,reconcile}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`::call`), `packages/plan-orchestrator/src/completer` (`::reconcile`).
- **Unaffected sibling and downstream folders:**
  - **Built:** `packages/publish-stage-port/src/{declaration,error,port,acceptance}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold`.
- **Coupled revision set:** **Yes** — `{packages/publish-stage-port/src/call, packages/publish-stage-port/src/reconcile}` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together so `reconcile/test_telemetry.rs`'s `set_global_default(IdleInterestSubscriber)` is removed atomically when both folders arm `telemetry_capture::capture::arm` in the shared unit-test binary.
