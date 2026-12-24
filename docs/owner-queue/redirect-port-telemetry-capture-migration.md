# Migrate `redirect-port/{call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/redirect-port/src/call`, `packages/redirect-port/src/reconcile`, `packages/redirect-port/src/port_substitute`
- **Held paths:** `packages/redirect-port/src/call`, `packages/redirect-port/src/reconcile`, `packages/redirect-port/src/port_substitute`
- **Raised from:** `packages/redirect-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/host-service-and-redirect-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/host-service-and-redirect-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `redirect-port/call`, `redirect-port/reconcile`, and `redirect-port/port_substitute`. All 7 folders of `packages/redirect-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`, `port_substitute`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/redirect-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/redirect-port`:**
  1. `packages/redirect-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/redirect-port/src/call` (built):** `src/call/test_telemetry_harness.rs` defines local `IdleInterestSubscriber` + `CallTelemetrySubscriber`, calls `set_global_default` / `with_default` / `rebuild_interest_cache()`, locks `TELEMETRY_CAPTURE_LOCK`, runs a 64-iteration `yield_now()` loop, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/redirect-port/src/reconcile` (built):** `src/reconcile/test_telemetry_capture.rs` defines local `IdleSubscriber` + `CaptureSubscriber`, calls `set_global_default` / `with_default` / `rebuild_interest_cache()`, locks `TELEMETRY_LOCK`, asserts telemetry on only 7 of the 22 `reconcile_redirect` branches, and `reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`. Because both `call` and `reconcile` install non-`telemetry-capture` global subscribers via `set_global_default` in the shared `redirect-port` unit-test binary, `{redirect_port::call, redirect_port::reconcile}` form a coupled revision set.
  4. **`packages/redirect-port/src/port_substitute` (built):** Emits `"redirect_substitute.invoke"` and `"redirect_substitute.observe_settlement"` spans and outcome events across all 13 branches (8 `invoke` + 5 `observe_settlement`) with zero `telemetry_capture::capture::arm` assertions, and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/redirect-port/Cargo.toml`:** Add under `[dev-dependencies]` (leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`, `port_substitute`)

1. **`packages/redirect-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by coupled `revise`).
   - Specify `#[cfg(test)]` verification of `"redirect_port.call"` spans and outcome events exclusively via `telemetry_capture::capture::arm` with zero local subscriber, lock, or warm-up loop.
   - Version `Requirements:` tags `SI-07@v2`, `IC-06@v2`.
   - Version all 5 `call_redirect` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-DISALLOWED-EXECUTION-SCOPE@v2`, `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-OUTPUT-RECEIPT-REFUSED@v2`, `BRANCH-CALL-FRESH-AND-RESUME-SUCCESS@v2`.

2. **`packages/redirect-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Specify `#[cfg(test)]` verification of `"redirect_reconcile"` spans, outcome events, and `"timing_policy.lease_duration_millis"` setting-named events exclusively via `telemetry_capture::capture::arm` with zero local subscriber or lock.
   - Version `Requirements:` tags `XA-03@v2`, `SI-07@v2`, `IC-06@v2`.
   - Version all 22 `reconcile_redirect` branches to `@v2`: `BRANCH-RECONCILE-UNSELECTED-REDIRECT-MEMBER@v2`, `BRANCH-RECONCILE-ZERO-START-TIMESTAMP@v2`, `BRANCH-RECONCILE-PRE-DISPATCH-ACCEPTANCE-REFUSAL@v2`, `BRANCH-RECONCILE-PRIOR-SNAPSHOT-FORM-MISMATCH@v2`, `BRANCH-RECONCILE-PRE-DISPATCH-OBSERVE-PAYLOAD-REFUSAL@v2`, `BRANCH-RECONCILE-RESUME-STORE-ERROR-PROPAGATED@v2`, `BRANCH-RECONCILE-RESUME-UNEXPECTED-STORE-OUTPUT@v2`, `BRANCH-RECONCILE-SETTLED-REPLAY-SLOT-DECODE-ERROR@v2`, `BRANCH-RECONCILE-SETTLED-REPLAY-OUTPUT-VALID@v2`, `BRANCH-RECONCILE-RECLAIMED-CUSTODY-SLOT-MISMATCH@v2`, `BRANCH-RECONCILE-OBSERVE-PORT-ERROR-PROPAGATED@v2`, `BRANCH-RECONCILE-OBSERVE-RECEIPT-REFUSAL@v2`, `BRANCH-RECONCILE-OBSERVED-COMMITTED-SETTLE-ERROR@v2`, `BRANCH-RECONCILE-OBSERVED-COMMITTED-OUTPUT-SETTLED@v2`, `BRANCH-RECONCILE-OBSERVED-STATE-SETTLE-ERROR@v2`, `BRANCH-RECONCILE-OBSERVED-STATE-SETTLED@v2`, `BRANCH-RECONCILE-UNAPPLIED-INVOKE-VALUE-REFUSAL-SETTLED@v2`, `BRANCH-RECONCILE-UNAPPLIED-INVOKE-VALUE-REFUSAL-SETTLE-FAILED@v2`, `BRANCH-RECONCILE-UNAPPLIED-INVOKE-NON-VALUE-ERROR-PROPAGATED@v2`, `BRANCH-RECONCILE-UNAPPLIED-INVOKE-OUTPUT-RECEIPT-REFUSAL@v2`, `BRANCH-RECONCILE-UNAPPLIED-INVOKE-SETTLE-ERROR@v2`, `BRANCH-RECONCILE-UNAPPLIED-INVOKE-OUTPUT-SETTLED@v2`.

3. **`packages/redirect-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"redirect_substitute.invoke"` and `"redirect_substitute.observe_settlement"` spans and outcome events exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags `SI-07@v2`, `IC-06@v2`, `XA-03@v2`.
   - Version all 13 `invoke` (8) and `observe_settlement` (5) branches to `@v2`: `BRANCH-INVOKE-PORT-PARAMS-OR-ACCEPTANCE-REFUSED@v2`, `BRANCH-INVOKE-FRESH-PRE-CUSTODY-FAULT-OR-DRIFT-REFUSED@v2`, `BRANCH-INVOKE-FRESH-STORE-ACQUIRE-REFUSED-OR-REPLAYED@v2`, `BRANCH-INVOKE-FRESH-POST-CUSTODY-CRASH-OR-NOTIFICATION-LOST@v2`, `BRANCH-INVOKE-FRESH-HEALTHY-APPLY-RESTORE-FINALIZE-AND-SETTLE@v2`, `BRANCH-INVOKE-RESUME-UNFENCED-STORE-MEDIATED@v2`, `BRANCH-INVOKE-RESUME-RECLAIMED-LEASE-CONTEXT-OR-TOKEN-REFUSED@v2`, `BRANCH-INVOKE-RESUME-RECLAIMED-LEASE-FENCED-EXECUTION@v2`, `BRANCH-OBSERVE-PAYLOAD-VALIDATION-REFUSED@v2`, `BRANCH-OBSERVE-PRE-CUSTODY-HOST-FAULT@v2`, `BRANCH-OBSERVE-COMMITTED-OUTPUT@v2`, `BRANCH-OBSERVE-SERVICE-STATE@v2`, `BRANCH-OBSERVE-UNAPPLIED-ON-HOST@v2`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/redirect-port/src/call`, `packages/redirect-port/src/reconcile`, `packages/redirect-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `redirect_port::{call,reconcile,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/{saga_runner,completer}`.
- **Unaffected sibling folders:** `packages/redirect-port/src/{declaration,error,port,acceptance}`.
- **Coupled revision set:** **Yes** — `{packages/redirect-port/src/call, packages/redirect-port/src/reconcile}` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together first; `packages/redirect-port/src/port_substitute` sits downstream of both and revises immediately after.
