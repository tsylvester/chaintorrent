# Migrate `install-stage-port/{call,reconcile}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/install-stage-port/src/call`, `packages/install-stage-port/src/reconcile`
- **Held paths:** `packages/install-stage-port/src/call`, `packages/install-stage-port/src/reconcile`
- **Raised from:** `packages/install-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/resolution-install-and-publish-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/resolution-install-and-publish-stage-ports.md` lines 19–21 (`### Import: telemetry-capture`, `- **Consumed by (\`dev-dependencies\` / \`test-support\` only):** \`{resolution,install,publish,claim}-stage-port/{call,reconcile}\``) and lines 43–44 (`install-stage-port/call` and `install-stage-port/reconcile` Components rows) already declare `telemetry-capture` (`test-support`) on `install-stage-port/call` and `install-stage-port/reconcile`. All 6 folders of `packages/install-stage-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/install-stage-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/install-stage-port`:**
  1. `packages/install-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/install-stage-port/src/call` (built):** `src/call/dispatch.rs` and `src/call/instrumentation.rs` emit `"install_stage_call"` `INFO` spans and `"install_stage_call completed"` (`INFO`) / `"install_stage_call failed"` (`WARN`) outcome events across all 7 `call_install_stage` branches with **zero** `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.
  3. **`packages/install-stage-port/src/reconcile` (built):** `src/reconcile/instrumentation.rs` and `src/reconcile/dispatch.rs` emit `"install_stage_reconcile"` `INFO` spans, `"install_stage_reconcile completed"` (`INFO`) / `"install_stage_reconcile failed"` (`WARN`) outcome events, and setting-named events (`"checkpoint_lease_ttl_millis"` and `"max_scan_batch_records"`) across all 33 `reconcile_install_stage` branches. `src/reconcile/test_telemetry.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, holds `static LOCK: Mutex<()>` and `static ANCHOR: OnceLock<()>`, calls `set_global_default(IdleInterestSubscriber)`, `with_default`, and `rebuild_interest_cache()` inside `with_captured_telemetry`, asserts telemetry on only 1 test, and `src/reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/install-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `protocol-products`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`)

1. **`packages/install-stage-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by coupled `revise`).
   - Under `call_install_stage`, specify `#[cfg(test)]` verification of `"install_stage_call"` `INFO` spans and `"install_stage_call completed"` (`INFO`) / `"install_stage_call failed"` (`WARN`) outcome events exclusively via `telemetry_capture::capture::arm` (target `"install_stage_port::call"`, bounded `max_records`, zero local subscriber, lock, or harness).
   - Version `Requirements:` tags `SI-01@v2`..`SI-20@v2` and `IC-01@v2`..`IC-08@v2`.
   - Version all 7 `call_install_stage` branches (`call/mod.rs:103-130`) to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-ONBOARDING-SECRET-WRAPPER-FORM-MISMATCH@v2`, `BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSED@v2`, `BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v2`, `BRANCH-CALL-FRESH-DISPATCH-ERROR@v2`, `BRANCH-CALL-RESUME-DISPATCH-SUCCESS@v2`, `BRANCH-CALL-RESUME-DISPATCH-ERROR@v2`.

2. **`packages/install-stage-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` alongside the existing `#![cfg_attr(any(test, feature = "test-support"), ...)]` line for `idempotency_store_port::port_substitute`.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Under `reconcile_install_stage`, specify `#[cfg(test)]` verification of `"install_stage_reconcile"` `INFO` spans, `"install_stage_reconcile completed"` / `"install_stage_reconcile failed"` outcome events, and setting-named events (`"checkpoint_lease_ttl_millis"`, `"max_scan_batch_records"`) exclusively via `telemetry_capture::capture::arm` (target `"install_stage_port::reconcile"`, bounded `max_records`, zero local subscriber, `set_global_default`/`with_default`/`rebuild_interest_cache`, serialization lock, or harness).
   - Version `Requirements:` tags `XA-03@v2`, `SI-06@v2`, `SI-08@v2`, `SI-14@v2`..`SI-18@v2`, `IC-03@v2`, `IC-06@v2`, `IC-07@v2`.
   - Version all 33 `reconcile_install_stage` branches (`reconcile/mod.rs:113-252`) to `@v2`: `BRANCH-RECONCILE-UNSELECTED-MEMBER@v2`, `BRANCH-RECONCILE-DECLARATION-MEMBER-MISMATCH@v2`, `BRANCH-RECONCILE-COMPOSITION-REFUSED@v2`, `BRANCH-RECONCILE-LEASE-TTL-MISMATCH@v2`, `BRANCH-RECONCILE-STORE-CAPABILITIES-INSUFFICIENT@v2`, `BRANCH-RECONCILE-ZERO-CALL-TIMESTAMP@v2`, `BRANCH-RECONCILE-SCAN-BATCH-LIMIT-OUT-OF-BOUNDS@v2`, `BRANCH-RECONCILE-TARGET-SCOPE-NOT-ADMITTED@v2`, `BRANCH-RECONCILE-LAPSED-BATCH-SCAN-FAILED@v2`, `BRANCH-RECONCILE-LAPSED-BATCH-UNEXPECTED-RESPONSE@v2`, `BRANCH-RECONCILE-LAPSED-BATCH-EMPTY@v2`, `BRANCH-RECONCILE-LAPSED-BATCH-UNEXPECTED-SAGA-RECORD@v2`, `BRANCH-RECONCILE-LAPSED-BATCH-DISALLOWED-SCOPE@v2`, `BRANCH-RECONCILE-LAPSED-BATCH-CUSTODY-MISMATCH@v2`, `BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-OUTPUT@v2`, `BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-FAILURE@v2`, `BRANCH-RECONCILE-RESUME-LIVE-LEASE-SKIPPED@v2`, `BRANCH-RECONCILE-RESUME-RECORD-ABSENT@v2`, `BRANCH-RECONCILE-RESUME-KEY-PAYLOAD-MISMATCH@v2`, `BRANCH-RECONCILE-RESUME-STORE-ERROR-OR-UNEXPECTED-VARIANT@v2`, `BRANCH-RECONCILE-RESUME-NON-MONOTONIC-TOKEN@v2`, `BRANCH-RECONCILE-RESUME-CUSTODY-MISMATCH@v2`, `BRANCH-RECONCILE-STAGE-OK-OUTPUT-CONFORMANCE-REJECTED@v2`, `BRANCH-RECONCILE-STAGE-OK-SETTLED-OUTPUT@v2`, `BRANCH-RECONCILE-STAGE-SETTLED-OBSERVED-FAILURE@v2`, `BRANCH-RECONCILE-SETTLE-SUPERSEDED-OR-LAPSED@v2`, `BRANCH-RECONCILE-SETTLE-STORE-ERROR-OR-UNEXPECTED-VARIANT@v2`, `BRANCH-RECONCILE-STAGE-ERR-LIVE-LEASE@v2`, `BRANCH-RECONCILE-STAGE-ERR-RETRYABLE@v2`, `BRANCH-RECONCILE-STAGE-ERR-KEY-PAYLOAD-MISMATCH@v2`, `BRANCH-RECONCILE-STAGE-ERR-VALUE-REFUSAL@v2`, `BRANCH-RECONCILE-STAGE-ERR-POST-EFFECT-FAILURE@v2`, `BRANCH-RECONCILE-INSTRUMENTATION-AND-BOUND-EVENTS@v2`.

3. **Follow-on coupled `revise` obligations (`{call, reconcile}`):**
   - In `reconcile`: remove all local subscriber/capture types, statics, and `with_captured_telemetry` from `src/reconcile/test_telemetry.rs`; migrate `test_telemetry.rs` and add `telemetry_capture::capture::arm` assertions covering all 33 `@v2` `reconcile_install_stage` branches; update out-of-date `Covers:` headers across `reconcile/` unit tests and doctests; remove ``//! Coupled: `crate::call` `` from `reconcile/mod.rs`.
   - In `call`: add `telemetry_capture::capture::arm` assertions covering all 7 `@v2` `call_install_stage` branches; update out-of-date `Covers:` headers across `call/` unit tests and doctests; remove ``//! Coupled: `crate::reconcile` `` from `call/mod.rs`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/install-stage-port/src/call`, `packages/install-stage-port/src/reconcile`.
- **Existing downstream folders on disk cross-referencing `install_stage_port::{call,reconcile}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`::call`), `packages/plan-orchestrator/src/completer` (`::reconcile`).
- **Unaffected sibling and downstream folders:**
  - **Built:** `packages/install-stage-port/src/{declaration,error,port,acceptance}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold`.
- **Coupled revision set:** **Yes** — `{packages/install-stage-port/src/call, packages/install-stage-port/src/reconcile}` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together so `reconcile/test_telemetry.rs`'s `set_global_default(IdleInterestSubscriber)` is removed atomically when both folders arm `telemetry_capture::capture::arm` in the shared unit-test binary.
