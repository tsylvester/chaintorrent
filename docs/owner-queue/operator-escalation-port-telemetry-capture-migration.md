# Migrate `operator-escalation-port/{reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/operator-escalation-port/src/reconcile`, `packages/operator-escalation-port/src/port_substitute`
- **Held paths:** `packages/operator-escalation-port/src/reconcile`, `packages/operator-escalation-port/src/port_substitute`
- **Raised from:** `packages/operator-escalation-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/process-and-custody-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-ports.md` (`### Import: telemetry-capture`, lines 20–22; Components table, lines 61–67: `call` line 65, `reconcile` line 66, `port_substitute` line 67) already declares `telemetry-capture` (`dev-dependencies` / `test-support` only) on `operator-escalation-port/call`, `operator-escalation-port/reconcile`, and `operator-escalation-port/port_substitute`.
- **Package manifest & sibling status:** `packages/operator-escalation-port/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]` and has **zero** unused crate dependencies. All 7 folders of `packages/operator-escalation-port` are **built** on disk: `declaration`, `error`, `port`, and `acceptance` emit zero `tracing`, and `call` is already 100% migrated (`#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`, all 6 `call_operator_escalation` `@v2` branches verified via `telemetry_capture::capture::arm`).
- **Defects verified across `packages/operator-escalation-port`:**
  1. **`packages/operator-escalation-port/src/reconcile` (built):** `src/reconcile/test_harness.rs` defines a local `TelemetryCaptureSubscriber`, `MapFieldVisitor`, `RecordedTelemetry`, `ThreadTelemetryGuard`, and `poll_future_with_telemetry` calling `tracing::subscriber::set_default` (with `src/reconcile/interface_outcomes.rs:440-454` exposing `#[cfg(test)]` `InternalTelemetryEventMap`, `InternalTelemetryEventRef`, `SharedRecordedTelemetryState`, and `PolledWithTelemetry` for it), zero tests use `telemetry_capture::capture::arm`, and `src/reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.
  2. **`packages/operator-escalation-port/src/port_substitute` (built):** `src/port_substitute/test_harness.rs` defines a local `TelemetryCaptureSubscriber`, `TELEMETRY_CAPTURE_LOCK`, and `poll_future_with_telemetry` calling `tracing::subscriber::set_default` and `tracing::callsite::rebuild_interest_cache()`, zero tests use `telemetry_capture::capture::arm`, and `src/port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` cross-referencing `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/operator-escalation-port/Cargo.toml`, `fuzz/Cargo.toml`, and `src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folders (`reconcile`, `port_substitute`)

1. **`packages/operator-escalation-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `Direct workspace tracing instrumentation and non-blocking concurrency`, specify `#[cfg(test)]` verification of `"operator_escalation_reconcile"` spans, `INFO`/`WARN` structured outcome events, and setting-named events (`"timing_policy.lease_duration_millis"`, `"repetition_policy"`, `"declaration.max_scan_batch_records"`) exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, and zero local capture harness or serialization lock.
   - Version `Requirements:` tags: `XA-03` -> `XA-03@v2`, `XA-04@v2` -> `XA-04@v3`.
   - Version all **23** `reconcile_operator_escalation` branches (`src/reconcile/mod.rs:88-179`) to `@v2`: `BRANCH-RECONCILE-UNSELECTED-ESCALATION-MEMBER@v2`, `BRANCH-RECONCILE-ZERO-START-TIMESTAMP@v2`, `BRANCH-RECONCILE-STAGE-COMPOSITION-REFUSAL@v2`, `BRANCH-RECONCILE-RETRY-ALERT-SLOT-FORM-REFUSAL@v2`, `BRANCH-RECONCILE-RETRY-ALERT-DECODE-REFUSAL@v2`, `BRANCH-RECONCILE-UPSTREAM-DESCRIPTOR-CONFLICT-OR-REFUSAL@v2`, `BRANCH-RECONCILE-RETRY-ALERT-KEY-OR-DIGEST-MISMATCH@v2`, `BRANCH-RECONCILE-BATCH-SCAN-STORE-ERROR-OR-MISMATCH@v2`, `BRANCH-RECONCILE-BATCH-ENTRY-INVARIANT-REFUSAL@v2`, `BRANCH-RECONCILE-RESUME-STORE-ERROR-PROPAGATED@v2`, `BRANCH-RECONCILE-SETTLED-REPLAY-OBSERVED-FAILURE@v2`, `BRANCH-RECONCILE-SETTLED-REPLAY-INVALID-SLOT-OR-RECEIPT@v2`, `BRANCH-RECONCILE-SETTLED-REPLAY-SUCCESS@v2`, `BRANCH-RECONCILE-RECLAIMED-UNEXPECTED-CUSTODY@v2`, `BRANCH-RECONCILE-PORT-INCIDENT-ERROR-PROPAGATED@v2`, `BRANCH-RECONCILE-PORT-RECEIPT-CONFORMANCE-REFUSAL@v2`, `BRANCH-RECONCILE-RECEIPT-SETTLE-STORE-ERROR@v2`, `BRANCH-RECONCILE-RECEIPT-COMMITTED-SUCCESS@v2`, `BRANCH-RECONCILE-MISSING-RECEIPT-AFTER-RETRY-REFUSAL@v2`, `BRANCH-RECONCILE-AWAIT-RETRY-PENDING-SUCCESS@v2`, `BRANCH-RECONCILE-CRASH-REPEATING-NO-EFFECT-REFUSAL@v2`, `BRANCH-RECONCILE-NO-EFFECT-SETTLED-SUCCESS@v2`, `BRANCH-RECONCILE-LAPSED-BATCH-COMPLETION-SUCCESS@v2`.

2. **`packages/operator-escalation-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `OperatorEscalationPortSubstitute` `tracing` instrumentation bullet, specify `#[cfg(test)]` verification of `"operator_escalation_substitute_escalate"` and `"operator_escalation_substitute_reconcile"` spans, `INFO`/`WARN` structured outcome events, and setting-named events (`"timing_policy.lease_duration_millis"`, `"max_operator_escalation_alert_encoded_bytes"`) exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, zero local capture harness, and zero retry, warm-up call, yield, sleep, or serialization lock around capture tests.
   - Version `Requirements:` tag: `XA-04@v2` -> `XA-04@v3`.
   - Version all **15** `IOperatorEscalationPort::{escalate_incident, reconcile_incident}` branches (`src/port_substitute/mod.rs:122-185`) to `@v2`: `BRANCH-ESCALATE-OUTER-PRE-EFFECT-UNAVAILABLE@v2`, `BRANCH-ESCALATE-OUTER-SINK-POLICY-REJECTED@v2`, `BRANCH-ESCALATE-SLOT-FORM-ACCEPTANCE-REFUSED@v2`, `BRANCH-ESCALATE-FRESH-RECEIPT-DECODE-OR-DIGEST-REFUSED@v2`, `BRANCH-ESCALATE-KEY-PAYLOAD-MISMATCH@v2`, `BRANCH-ESCALATE-SETTLED-REPLAY-OR-REPLAYED-FAILURE@v2`, `BRANCH-ESCALATE-LIVE-LEASE-CONFLICT-OR-UNKNOWN-RESUME-KEY@v2`, `BRANCH-ESCALATE-IN-FLIGHT-INTERRUPTED-OR-OVERFLOW@v2`, `BRANCH-ESCALATE-OBSERVED-SERVICE-REJECTION-SETTLED@v2`, `BRANCH-ESCALATE-COMMIT-INCIDENT-AND-POST-COMMIT-OUTCOME@v2`, `BRANCH-RECONCILE-INCIDENT-OUTER-REFUSAL-OR-PLAN-FORM-REFUSED@v2`, `BRANCH-RECONCILE-INCIDENT-RETRY-ALERT-DECODE-OR-SCOPE-REFUSED@v2`, `BRANCH-RECONCILE-INCIDENT-SUPERSEDED-TOKEN-OR-FINGERPRINT-MISMATCH@v2`, `BRANCH-RECONCILE-INCIDENT-EXISTING-REPLAY-OR-OBSERVED-FAILURE@v2`, `BRANCH-RECONCILE-INCIDENT-ABSENT-PROBE-OR-FENCED-RETRY-RECORD@v2`.

3. **Follow-on `revise` obligations (`reconcile`, then `port_substitute`):**
   - In `reconcile`: delete all local subscriber/capture items from `src/reconcile/test_harness.rs` and `src/reconcile/interface_outcomes.rs`, migrate all `reconcile` unit tests onto `telemetry_capture::capture::arm` covering all **23** `@v2` branches, and update out-of-date `Covers:` headers in `reconcile/`.
   - In `port_substitute`: delete all local subscriber/lock/capture items from `src/port_substitute/test_harness.rs`, migrate and expand tests onto `telemetry_capture::capture::arm` covering all **15** `@v2` branches, and update out-of-date `Covers:` headers in `port_substitute/`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/operator-escalation-port/src/reconcile`, `packages/operator-escalation-port/src/port_substitute`.
- **Folders entering post-commit cross-reference `validate` reach per `docs/agents/process/roles.md` (every folder whose module documentation holds `Requirements:` tags and cross-references an edited folder; zero code or test breaks expected):**
  - **Built sibling folder (`reconcile` edit reach):** `packages/operator-escalation-port/src/port_substitute` (holds `Requirements:` tags and cross-references `crate::reconcile`).
  - **Built downstream folder (`reconcile` and `port_substitute` edit reach):** `packages/adapter-operator-escalation-ipc/src/adapter` (holds `Requirements:` tags and cross-references `operator_escalation_port::{reconcile,port_substitute}`).
  - **Plan-only downstream folder on `HEAD` (`reconcile` and `port_substitute` edit reach):** `packages/plan-orchestrator/src/completer` (`mod.rs` only, holding `Requirements:` tags and cross-referencing `operator_escalation_port::{reconcile,port_substitute}`).
- **Unaffected sibling and other downstream folders on disk:**
  - **Built:** `packages/operator-escalation-port/src/{declaration,error,port,acceptance,call}`, `packages/adapter-operator-escalation-ipc/src/{settings,declaration,error}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold` (`declaration`/`acceptance` only) and `packages/plan-orchestrator/src/saga_runner` (`call` only).
- **Coupled revision set:** None (neither `reconcile` nor `port_substitute` calls `set_global_default`; `reconcile` revises ahead of `port_substitute` in dependency order; add no `Coupled:` line).
