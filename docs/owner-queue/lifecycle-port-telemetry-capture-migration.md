# Migrate `lifecycle-port/{call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/lifecycle-port/src/call`, `packages/lifecycle-port/src/reconcile`, `packages/lifecycle-port/src/port_substitute`
- **Held paths:** `packages/lifecycle-port/src/call`, `packages/lifecycle-port/src/reconcile`, `packages/lifecycle-port/src/port_substitute`
- **Raised from:** `packages/lifecycle-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/host-service-and-redirect-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/host-service-and-redirect-ports.md` (`### Import: telemetry-capture`, lines 19–21; Components table, lines 37–39) already declares `telemetry-capture` (`dev-dependencies` / `test-support` only) on `lifecycle-port/call`, `lifecycle-port/reconcile`, and `lifecycle-port/port_substitute`. All 7 folders of `packages/lifecycle-port` are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing`), and `packages/lifecycle-port/Cargo.toml` has **zero** unused crate dependencies.
- **Defects verified across `packages/lifecycle-port`:**
  1. `packages/lifecycle-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/lifecycle-port/src/call` (built):** `src/call/test_call_outcomes.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default(IdleInterestSubscriber)`, `with_default`, and `rebuild_interest_cache()`, locks `TELEMETRY_CAPTURE_LOCK`, runs a 64-iteration `yield_now()` warm-up loop, asserts telemetry on only 3 of the 6 `call_lifecycle` branches, and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/lifecycle-port/src/reconcile` (built):** `src/reconcile/test_port_harness.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default(IdleInterestSubscriber)` and `with_default`, asserts telemetry on only a subset of the 16 `reconcile_lifecycle` branches, and `src/reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`. Because both `call` and `reconcile` install `set_global_default(IdleInterestSubscriber)` in the shared `lifecycle-port` unit-test binary, `{lifecycle_port::call, lifecycle_port::reconcile}` form a coupled revision set.
  4. **`packages/lifecycle-port/src/port_substitute` (built):** Emits `"lifecycle_substitute_invoke"` spans, outcome events, and setting-named events (`"lifecycle.configured_deadline_millis"`, `"lifecycle.lease_ttl_millis"`) across all 9 `ILifecyclePort::invoke` branches with **zero** `telemetry_capture::capture::arm` assertions, and `src/port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/lifecycle-port/Cargo.toml`:** Add under `[dev-dependencies]` alphabetically after `subtle.workspace = true` (leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`, `port_substitute`)

1. **`packages/lifecycle-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by coupled `revise`).
   - Under `Direct tracing instrumentation, non-blocking concurrency, and cancel safety`, specify `#[cfg(test)]` verification of `"lifecycle_call"` spans and `INFO`/`WARN` outcome events exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, zero `TELEMETRY_CAPTURE_LOCK`, and zero `yield_now()` warm-up loop.
   - Version `Requirements:` tags: `SI-06@v2`, `IC-03@v2`.
   - Version all **6** `call_lifecycle` branches (`src/call/mod.rs:58-89`) to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL@v2`, `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-INSPECTION@v2`, `BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-POST-EFFECT@v2`, `BRANCH-CALL-SUCCESS@v2`.

2. **`packages/lifecycle-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Under the direct workspace `tracing` bullet, specify `#[cfg(test)]` verification of `"lifecycle_reconcile"` spans, `INFO`/`WARN` outcome events, and `"timing_policy.lease_duration_millis"` setting-named events exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` or `set_global_default`/`with_default`.
   - Version `Requirements:` tags: `XA-03@v2`, `SI-06@v2`, `IC-03@v2`.
   - Version all **16** `reconcile_lifecycle` branches (`src/reconcile/mod.rs:73-160`) to `@v2`: `BRANCH-RECONCILE-ZERO-TIMESTAMP-OR-BATCH-REFUSAL@v2`, `BRANCH-RECONCILE-UNSELECTED-MEMBER@v2`, `BRANCH-RECONCILE-READ-ONLY-INSPECTION-REFUSAL@v2`, `BRANCH-RECONCILE-ACCEPTANCE-REFUSAL@v2`, `BRANCH-RECONCILE-EXECUTION-SCOPE-MISMATCH@v2`, `BRANCH-RECONCILE-INVALID-TARGET-COMMAND@v2`, `BRANCH-RECONCILE-STORE-DISCOVERY-OR-REPLAY-ERROR@v2`, `BRANCH-RECONCILE-NON-LAPSED-ALREADY-SETTLED-REPLAY@v2`, `BRANCH-RECONCILE-LAPSED-SUMMARY-CUSTODY-OR-FINGERPRINT-MISMATCH@v2`, `BRANCH-RECONCILE-INSPECTION-UNSUPPORTED-WITHOUT-CRASH-REPETITION@v2`, `BRANCH-RECONCILE-HOST-INSPECTION-PORT-OR-RECEIPT-ERROR@v2`, `BRANCH-RECONCILE-HOST-UNRESOLVABLE-ESCALATION@v2`, `BRANCH-RECONCILE-HOST-APPLIED-DIRECT-SETTLEMENT@v2`, `BRANCH-RECONCILE-HOST-CONFLICT-OBSERVED-SETTLEMENT@v2`, `BRANCH-RECONCILE-RESUME-THROUGH-PORT-ERROR@v2`, `BRANCH-RECONCILE-RESUME-THROUGH-PORT-AND-SETTLE@v2`.

3. **`packages/lifecycle-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `LifecyclePortSubstitute`'s `tracing` bullet, specify `#[cfg(test)]` verification of `"lifecycle_substitute_invoke"` spans, `INFO`/`WARN` outcome events, and setting-named events (`"lifecycle.configured_deadline_millis"`, `"lifecycle.lease_ttl_millis"`) exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags: `SI-06@v2`, `IC-03@v2`, `XA-03@v2`.
   - Version all **9** `ILifecyclePort::invoke` branches (`src/port_substitute/mod.rs:192-246`) to `@v2`: `BRANCH-INVOKE-OUTER-PRE-CUSTODY-UNAVAILABLE-OR-DEADLINE@v2`, `BRANCH-INVOKE-OUTER-PRE-CUSTODY-PRIVILEGE-REFUSED@v2`, `BRANCH-INVOKE-ACCEPTANCE-FORM-REFUSAL@v2`, `BRANCH-INVOKE-EXECUTION-SCOPE-OR-RECEIPT-REFUSAL@v2`, `BRANCH-INVOKE-READ-ONLY-INSPECTION@v2`, `BRANCH-INVOKE-STORE-REPLAY-OR-CUSTODY-REFUSAL@v2`, `BRANCH-INVOKE-POST-CUSTODY-CRASH-BEFORE-EFFECT@v2`, `BRANCH-INVOKE-HOST-CONFLICT-OBSERVED-SETTLEMENT@v2`, `BRANCH-INVOKE-HOST-MUTATION-AND-POST-EFFECT-FAULTS-OR-SETTLE@v2`.

4. **Follow-on `revise` obligations (coupled `{call, reconcile}` first, then `port_substitute`):**
   - In coupled `{call, reconcile}`: delete all local subscriber/lock/warm-up machinery from `src/call/test_call_outcomes.rs` and `src/reconcile/test_port_harness.rs`, migrate and expand tests onto `telemetry_capture::capture::arm` covering all **6** `@v2` `call` branches and all **16** `@v2` `reconcile` branches, update out-of-date `Covers:` headers, and remove mutual `Coupled:` lines.
   - In `port_substitute`: add `telemetry_capture::capture::arm` assertions covering all **9** `@v2` branches + both setting-named events, and update out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/lifecycle-port/src/call`, `packages/lifecycle-port/src/reconcile`, `packages/lifecycle-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `lifecycle_port::{call,reconcile,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`lifecycle_port::call`) and `packages/plan-orchestrator/src/completer` (`lifecycle_port::{reconcile,port_substitute}`).
- **Unaffected sibling and other downstream folders on disk:**
  - **Built:** `packages/lifecycle-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold` (`lifecycle_port::{declaration,acceptance}` only).
- **Coupled revision set:** **Yes** — `{packages/lifecycle-port/src/call, packages/lifecycle-port/src/reconcile}` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together first; `packages/lifecycle-port/src/port_substitute` sits downstream of both and revises immediately after.
