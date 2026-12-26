# Remove Telemetry Duration Measurement (`duration_millis` / Telemetry-Only `MonotonicSample`) and Add `telemetry_capture::capture` Cross-Reference in `adapter-operator-escalation-ipc/adapter`

- **Kind:** `correction`
- **Status:** `released` (validated by `validate-discovery` run `1b5d0c30`; held until Step 2 planning-document pass lands)
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/adapter-operator-escalation-ipc/src/adapter`
- **Held paths:** `packages/adapter-operator-escalation-ipc/src/adapter`
- **Raised from:** `packages/adapter-operator-escalation-ipc` (`telemetry-capture` and `required-instrumentation` audit, restated to resolve `validate-discovery` run `0fa6a57a` against `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/process-and-custody-adapters.md`)

## Rules Basis

- Adapters report what built code does (`docs/agents/standards/code/instrumentation/required-instrumentation.md`): every port operation and every call into the application runs inside a span carrying each identifier the call names, every outcome emits a structured event in that span (with error events carrying disposition and refusal detail as identifiers and form descriptors), and every elapsed deadline, retry, reached bound, or lapsed lease emits a structured event naming the setting that governed it.
- The collector timestamps the start of every span and every event; a duration is the difference between two timestamps, calculated by whoever reads them. **No adapter code measures, stores, or reports a duration**; operational `clock-port` use (wall-clock timestamps for dispatch, lease, and outcome settlement) is preserved.
- `tracing` is required on port operations and calls into the application, not on pure pre-fold JSON configuration admission (`settings`) or static declaration binding (`declaration`).
- Tests assert adapter instrumentation exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`), and module documentation cross-references `[`telemetry_capture::capture`]` via `#![cfg_attr(test, doc = ...)]` rather than plain backticks (`docs/agents/standards/structure/workplan-structure/edges.md`).

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-adapters.md` (`### Import: telemetry-capture`, line 22, and Components table row line 73) already declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-operator-escalation-ipc/adapter` and omits it on `adapter-operator-escalation-ipc/settings` (line 70) and `adapter-operator-escalation-ipc/declaration` (line 71). All 4 folders of `packages/adapter-operator-escalation-ipc` are **built** on disk, `Cargo.toml` already declares `telemetry-capture` in `[dev-dependencies]`, and zero local `tracing::Subscriber` exists anywhere in the package.
- **Unrequired / out-of-scope folders (`settings`, `declaration`, `error`):**
  - Neither `required-instrumentation.md` nor `observable-in-operation.md` requires `tracing` on pure pre-fold JSON configuration admission (`src/settings`) or static declaration binding (`src/declaration`). Existing undocumented `tracing` calls in `src/settings/mod.rs` (lines 381, 394, 406, 423, 500) and `src/declaration/mod.rs` (line 428) are unrequired and out of scope for this correction; `src/settings`, `src/declaration`, `src/error`, and `docs/planning/dependency-map/process-and-custody-adapters.md` require zero edits.
- **Defects verified in `packages/adapter-operator-escalation-ipc/src/adapter` (built):**
  1. **Missing `telemetry_capture::capture` module-doc cross-reference:** `src/adapter/mod.rs:47` names `` `telemetry_capture::capture` `` in plain backticks instead of a `#![cfg_attr(test, doc = ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  2. **Prohibited telemetry duration measurement (`duration_millis` and telemetry-only `MonotonicSample` reads):**
     - `src/adapter/mod.rs`:
       - line 46: documents `duration_millis` computed via `u64::saturating_sub` over injected `clock-port/call` `MonotonicSample` readings;
       - line 90 (`BRANCH-ESCALATE-SLOT-FORM-REFUSED`) and line 152 (`BRANCH-RECONCILE-SLOT-FORM-REFUSED`): specify `duration_millis = 0` on error outcome events;
       - line 100 (`BRANCH-ESCALATE-PRE-DISPATCH-CLOCK-ERROR`) and line 160 (`BRANCH-RECONCILE-CLOCK-ERROR`): include telemetry-only `MonotonicSample` alongside operational `WallClockSample`;
       - lines 114, 122, 130 (`BRANCH-ESCALATE-SETTLED-REPLAY-SUCCESS`, `BRANCH-ESCALATE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL`, `BRANCH-ESCALATE-RESUME-ABSENT-SINK-WITHOUT-CACHED-ALERT`): list `call_clock` in `Dependency:` solely for post-call `elapsed_monotonic_millis`;
       - line 146 (`BRANCH-ESCALATE-COMMIT-SUCCESS-OR-POST-SETTLEMENT-NOTIFICATION-FAILED`), line 184 (`BRANCH-RECONCILE-ABSENT-PROBE-NONE`), and line 188 (`BRANCH-RECONCILE-RECEIPT-RETURNED-OR-POST-SETTLEMENT-NOTIFICATION-FAILED`): mandate sampling completion `MonotonicSample` via `call_clock` for `duration_millis` (`u64::saturating_sub`).
     - `src/adapter/telemetry.rs`:
       - line 34 (`OutcomeEventContext::duration_millis`), line 54 (`emit_success_outcome_event` emitting `duration_millis`), line 68 (`emit_error_outcome_event` emitting `duration_millis`);
       - lines 124–180 (`sample_monotonic_millis`, used exclusively for duration telemetry);
       - lines 329–344 (`elapsed_monotonic_millis`, computing `end_millis.saturating_sub(started_monotonic_millis)`).
     - `src/adapter/escalate.rs`:
       - lines 35–36 (imports `elapsed_monotonic_millis`, `sample_monotonic_millis`);
       - lines 126, 166, 194, 224, 243 (`duration_millis: 0_u64` on early-return error events);
       - lines 285, 290 (pre-dispatch `sample_monotonic_millis` and `duration_millis: 0_u64` on error);
       - lines 303, 311, 333, 341, 355, 363, 387, 397, 408 (`elapsed_monotonic_millis` calls and `duration_millis` fields on outcome events).
     - `src/adapter/reconcile.rs`:
       - lines 36–37 (imports `elapsed_monotonic_millis`, `sample_monotonic_millis`);
       - lines 86, 126, 154, 171 (`duration_millis: 0_u64` on early-return error events);
       - lines 193, 198 (pre-dispatch `sample_monotonic_millis` and `duration_millis: 0_u64` on error);
       - lines 211, 219, 241, 249, 290, 298, 316, 326, 337 (`elapsed_monotonic_millis` calls and `duration_millis` fields on outcome events).
     - `src/adapter/test_escalate.rs`:
       - lines 59, 62, 111 (`duration_millis = 0` / `e.field("duration_millis") == Some("0")` in `escalate_refuses_mismatched_slot_form_ahead_of_clock_and_io`);
       - lines 236, 252, 276 (`PreDispatch Monotonic ClockError` / `ClockOperationKind::MonotonicSample` / `IpcEscalationClockOperation::Monotonic` in `escalate_preserves_pre_dispatch_clock_error`);
       - lines 383, 497 (`monotonic duration telemetry` / `e.field("duration_millis") != Some("0")` in `escalate_commit_replay_saga_run_derivation_and_post_settlement_notification_failed`).
     - `src/adapter/test_reconcile.rs`:
       - lines 222, 229 (`ClockOperationKind::MonotonicSample` / `IpcEscalationClockOperation::Monotonic` in `reconcile_handles_clock_connect_in_flight_transport_and_deadline_errors`);
       - lines 516, 524 (virtual-clock `auto_step_millis = 1_u64` offset `TEST_INITIAL_UNIX_MILLIS + 22_u64` for `observed_at_unix_millis` and `settled_at_unix_millis` in `reconcile_covers_probe_retry_superseded_policy_notification_and_observed_rejections`, coupled to the removed `MonotonicSample` calls).
     - `src/adapter/test.rs`:
       - lines 116, 196 (`call #3` comment / `fail_on_call: 3_usize` in `escalate_preserves_outcome_settlement_clock_error_after_sink_ack`, which counted the pre-dispatch `sample_monotonic_millis` as call #1).

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/process-and-custody-adapters.md`:** None required (`adapter-operator-escalation-ipc/adapter` already declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on lines 22 and 73, and `settings`/`declaration` do not require it).
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-operator-escalation-ipc/Cargo.toml`, `fuzz/Cargo.toml`, and `src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folders (`adapter`)

1. **`packages/adapter-operator-escalation-ipc/src/adapter/mod.rs`:**
   - Directly below lines 6–9, add `#![cfg_attr(test, doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`, and update line 47 to match (removing plain-backtick `telemetry_capture::capture` as the sole reference).
   - At line 46, remove the `duration_millis` (`u64::saturating_sub` over injected `clock-port/call` `MonotonicSample` readings) obligation from the structured outcome event specification; state explicitly that spans and events emit zero duration or timer fields (the collector timestamps spans and events) while retaining operational `clock-port/call` `WallClockSample` reads for dispatch and settlement timestamps.
   - Version `Requirements:` tags to concrete `@v2`: `XA-03@v2`, `XA-04@v2`, `RO-05@v2`.
   - Update and version all affected `BRANCH-*` tags to concrete `@v2`:
     - `BRANCH-ESCALATE-SLOT-FORM-REFUSED@v2` (line 90): remove `(duration_millis = 0)` from the error outcome `tracing::warn!` event obligation.
     - `BRANCH-ESCALATE-PRE-DISPATCH-CLOCK-ERROR@v2` (line 100): narrow `MonotonicSample` or `WallClockSample` to `WallClockSample` only.
     - `BRANCH-ESCALATE-SETTLED-REPLAY-SUCCESS@v2` (line 114): remove telemetry-only `call_clock` in `[clock_port::call]` from `Dependency:`.
     - `BRANCH-ESCALATE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL@v2` (line 122): remove telemetry-only `call_clock` in `[clock_port::call]` from `Dependency:`.
     - `BRANCH-ESCALATE-RESUME-ABSENT-SINK-WITHOUT-CACHED-ALERT@v2` (line 130): remove telemetry-only `call_clock` in `[clock_port::call]` from `Dependency:`.
     - `BRANCH-ESCALATE-COMMIT-SUCCESS-OR-POST-SETTLEMENT-NOTIFICATION-FAILED@v2` (line 146): remove completion `MonotonicSample` via `call_clock` for `duration_millis` (`u64::saturating_sub`).
     - `BRANCH-RECONCILE-SLOT-FORM-REFUSED@v2` (line 152): remove `(duration_millis = 0)` from the error outcome `tracing::warn!` event obligation.
     - `BRANCH-RECONCILE-CLOCK-ERROR@v2` (line 160): narrow `MonotonicSample` or `WallClockSample` to `WallClockSample` only.
     - `BRANCH-RECONCILE-ABSENT-PROBE-NONE@v2` (lines 184–185): remove completion `MonotonicSample` via `call_clock` for `duration_millis` (`u64::saturating_sub`) and update `Dependency:` to `none`.
     - `BRANCH-RECONCILE-RECEIPT-RETURNED-OR-POST-SETTLEMENT-NOTIFICATION-FAILED@v2` (lines 188–189): remove completion `MonotonicSample` via `call_clock` for `duration_millis` (`u64::saturating_sub`) and remove telemetry-only `call_clock` in `[clock_port::call]` from `Dependency:`.

2. **Follow-on `revise` obligations (`packages/adapter-operator-escalation-ipc/src/adapter`):**
   - Remove `OutcomeEventContext::duration_millis`, `duration_millis` fields from `emit_success_outcome_event` and `emit_error_outcome_event`, `sample_monotonic_millis`, and `elapsed_monotonic_millis` from `src/adapter/telemetry.rs` (lines 34, 54, 68, 124–180, 329–344).
   - Remove all `sample_monotonic_millis`, `elapsed_monotonic_millis`, and `duration_millis` usages from `src/adapter/escalate.rs` (lines 35–36, 126, 166, 194, 224, 243, 285, 290, 303, 311, 333, 341, 355, 363, 387, 397, 408) and `src/adapter/reconcile.rs` (lines 36–37, 86, 126, 154, 171, 193, 198, 211, 219, 241, 249, 290, 298, 316, 326, 337).
   - Update `src/adapter/test_escalate.rs` (remove `duration_millis` assertions at lines 59, 62, 111, 383, 497 and assert `duration_millis` is absent on outcome events; update `escalate_preserves_pre_dispatch_clock_error` at lines 236, 252, 276 to `ClockOperationKind::WallClockSample` and `IpcEscalationClockOperation::WallClock`), `src/adapter/test_reconcile.rs` (update `reconcile_handles_clock_connect_in_flight_transport_and_deadline_errors` at lines 222, 229 to `WallClockSample` / `WallClock`; adjust virtual-clock expected timestamps in `reconcile_covers_probe_retry_superseded_policy_notification_and_observed_rejections` at lines 516, 524), `src/adapter/test.rs` (adjust `call #3` comment / `fail_on_call` from `3_usize` to `2_usize` at lines 116, 196), and update all affected `Covers:` headers to the `@v2` requirement and branch tags.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/adapter-operator-escalation-ipc/src/adapter`.
- **Unchanged sibling folders:** `packages/adapter-operator-escalation-ipc/src/settings`, `packages/adapter-operator-escalation-ipc/src/declaration`, `packages/adapter-operator-escalation-ipc/src/error` (none depend on `adapter`; zero edits).
- **Downstream workspace folders:** Zero downstream workspace packages on disk depend on or cross-reference `adapter-operator-escalation-ipc`.
- **Coupled revision set:** None (changes are confined to `packages/adapter-operator-escalation-ipc/src/adapter` with zero public signature/type changes and zero local `tracing::Subscriber`; add no `Coupled:` line).
