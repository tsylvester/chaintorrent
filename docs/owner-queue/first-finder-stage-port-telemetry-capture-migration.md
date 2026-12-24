# Migrate `first-finder-stage-port/{call,reconcile}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/first-finder-stage-port/src/call`, `packages/first-finder-stage-port/src/reconcile`
- **Held paths:** `packages/first-finder-stage-port/src/call`, `packages/first-finder-stage-port/src/reconcile`
- **Raised from:** `packages/first-finder-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `first-finder-stage-port/call` and `first-finder-stage-port/reconcile`. All 6 folders of `packages/first-finder-stage-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/first-finder-stage-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/first-finder-stage-port`:**
  1. `packages/first-finder-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/first-finder-stage-port/src/call` (built):** `src/call/dispatch.rs` emits `"first_finder_stage_call"` spans and `"first_finder_stage_call_completed"` / `"first_finder_stage_call_failed"` outcome events across all 4 `call_first_finder_stage` branches with **zero** `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/first-finder-stage-port/src/reconcile` (built):** `src/reconcile/test.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default` / `with_default`, wraps capture in `run_with_tracing_capture` (`test_reconcile_prechecks_and_scan.rs`, `test_reconcile_scan.rs`, `test_stateful_substitute_and_tracing.rs`), and `reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/first-finder-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`)

1. **`packages/first-finder-stage-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `call_first_finder_stage`, specify `#[cfg(test)]` verification of `"first_finder_stage_call"` spans and `"first_finder_stage_call_completed"` / `"first_finder_stage_call_failed"` events exclusively via `telemetry_capture::capture::arm` (target `"first_finder_stage_port::call"`, bounded `max_records`).
   - Version `Requirements:` tags `FF-01@v2`..`FF-09@v2` and `CR-05@v2`.
   - Version all 4 `call_first_finder_stage` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER-WITHOUT-SINGLE-USE@v2`, `BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVER-SINGLE-USE@v2`, `BRANCH-CALL-DISPATCH-FRESH-OR-RESUME-SUCCESS@v2`, `BRANCH-CALL-DISPATCH-ERROR-PROPAGATION@v2`.

2. **`packages/first-finder-stage-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `reconcile_first_finder_stage`, specify `#[cfg(test)]` verification of `"first_finder_stage_reconcile"` spans, setting-named events (`"timing_policy.lease_duration_millis"`, `"reconcile.max_records_per_pass"`), and `INFO`/`WARN` outcome events exclusively via `telemetry_capture::capture::arm` (target `"first_finder_stage_port::reconcile"`, bounded `max_records`, zero local subscriber or harness).
   - Version `XA-03` -> `XA-03@v2`.
   - Version all 9 `reconcile_first_finder_stage` branches to `@v2`: `BRANCH-RECONCILE-UNSELECTED-STAGE-MEMBER@v2`, `BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2`, `BRANCH-RECONCILE-TARGET-KEY-SCOPE-DISALLOWED@v2`, `BRANCH-RECONCILE-SCAN-STORE-FAILURE@v2`, `BRANCH-RECONCILE-SCAN-UNEXPECTED-OUTPUT@v2`, `BRANCH-RECONCILE-SCAN-EMPTY-BATCH@v2`, `BRANCH-RECONCILE-RESUME-SKIP-LIVE-LEASE-OR-ABSENT@v2`, `BRANCH-RECONCILE-STAGE-CONCURRENT-LIVE-LEASE-OR-REPLAYED-FAILURE@v2`, `BRANCH-RECONCILE-STAGE-COMPLETED-OR-CHECKPOINTED@v2`.

3. **Follow-on `revise` obligations (`reconcile` first to delete `set_global_default(IdleInterestSubscriber)` from the shared `first-finder-stage-port` test binary, or `reconcile` and `call` together):**
   - Wait — because `reconcile/test.rs` installs `set_global_default(IdleInterestSubscriber)` in the shared `first-finder-stage-port` unit-test binary and `call` adds `telemetry_capture::capture::arm` tests in that same binary, `call` and `reconcile` **must declare mutual `//! Coupled:` lines** (`//! Coupled: crate::reconcile` and `//! Coupled: crate::call`, backticked) or revise `reconcile` first; declaring mutual ``//! Coupled: `` lines guarantees `reconcile`'s `set_global_default(IdleInterestSubscriber)` is removed in the exact same `revise` unit that arms `telemetry_capture::capture::arm` in `call`!

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/first-finder-stage-port/src/call`, `packages/first-finder-stage-port/src/reconcile`.
- **Existing downstream folders on disk cross-referencing `first_finder_stage_port::{call,reconcile}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/{saga_runner,completer}`.
- **Unaffected sibling folders:** `packages/first-finder-stage-port/src/{declaration,error,port,acceptance}`.
- **Coupled revision set:** **Yes** — `packages/first-finder-stage-port/src/call` and `packages/first-finder-stage-port/src/reconcile` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together so `reconcile`'s `set_global_default(IdleInterestSubscriber)` is removed atomically when `call` and `reconcile` arm `telemetry_capture::capture::arm` in the shared test binary.
