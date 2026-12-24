# Migrate `payment-port/{call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/payment-port/src/call`, `packages/payment-port/src/reconcile`, `packages/payment-port/src/port_substitute`
- **Held paths:** `packages/payment-port/src/call`, `packages/payment-port/src/reconcile`, `packages/payment-port/src/port_substitute`
- **Raised from:** `packages/payment-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/settlement-and-claim-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/settlement-and-claim-ports.md` (`### Import: telemetry-capture`, heading line 19, `Consumed by` bullet line 21, and `Components` rows at lines 37–39) already declares `telemetry-capture` (`test-support`) on `payment-port/call`, `payment-port/reconcile`, and `payment-port/port_substitute` (`RO-04`, `RO-05`, `XA-07` belong to `telemetry-capture` per `docs/planning/technical-requirements.md` line 64). All 7 folders of `packages/payment-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`, `port_substitute`) are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing` and require zero edits). `packages/payment-port/Cargo.toml` has **zero** unused crate dependencies.
- **Defects verified across `packages/payment-port`:**
  1. `packages/payment-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/payment-port/src/call` (built):** Wraps all 14 `call_payment` branches (`src/call/mod.rs:64-127`) inside `"payment_port.call_payment"` spans emitting `"payment_port.call_payment.success"` / `"payment_port.call_payment.error"` outcome events with **zero** `telemetry_capture::capture::arm` assertions, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. **`packages/payment-port/src/reconcile` (built):** Wraps all 25 `reconcile_payment_lease` branches (`src/reconcile/mod.rs:91-191`) inside `"payment_reconcile"` spans emitting `"payment_reconcile_outcome"` events and setting-named events (`"idempotency_store.timing_policy.lease_duration_millis"`, `"payment_plan_params.max_lock_expiry_window_seconds"`, `"payment_plan_params.call_deadline_millis"`) with **zero** `telemetry_capture::capture::arm` assertions, and `reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  4. **`packages/payment-port/src/port_substitute` (built):** Instruments all 15 `IPaymentPort::invoke` branches and all 3 `IPaymentPort::inspect_lock_status` branches plus setting-named `"payment_port_substitute_setting_event"` events (`"payment_plan_params.call_deadline_millis"`, `"payment_plan_params.max_lock_expiry_window_seconds"`) with **zero** `telemetry_capture::capture::arm` assertions, and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  - Zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, `rebuild_interest_cache`, warm-up loop, or capture-serialization lock exists anywhere in `packages/payment-port`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/payment-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `packages/payment-port/src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`, `port_substitute`)

1. **`packages/payment-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `Direct tracing instrumentation and concurrency guarantees`, specify `#[cfg(test)]` verification of `"payment_port.call_payment"` spans and `"payment_port.call_payment.success"` / `"payment_port.call_payment.error"` events exclusively via `telemetry_capture::capture::arm` (target `"payment_port::call"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `LC-05@v2`, `LC-10@v2`, `RO-02@v2`, `BS28@v2`.
   - Version all **14** `call_payment` branches (`src/call/mod.rs:64-127`) to `@v2`: `BRANCH-CALL-MEMBER-ID-MISMATCH@v2`, `BRANCH-CALL-INVALID-PLAN-PARAMS@v2`, `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH@v2`, `BRANCH-CALL-FRESH-INPUT-FORM-INVALID@v2`, `BRANCH-CALL-FRESH-PLAN-ALIGNMENT-REFUSED@v2`, `BRANCH-CALL-FRESH-FUNDING-OR-EXPIRY-REFUSED@v2`, `BRANCH-CALL-FRESH-SLOT-FORM-MISMATCH@v2`, `BRANCH-CALL-RESUME-OUTPUT-FORM-INVALID@v2`, `BRANCH-CALL-RESUME-OUTPUT-FORM-MISMATCH@v2`, `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSED@v2`, `BRANCH-CALL-FRESH-SUCCESS@v2`, `BRANCH-CALL-RESUME-SUCCESS@v2`.

2. **`packages/payment-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` alongside the existing `#[cfg_attr(any(test, feature = "test-support"), ...)]` cross-reference.
   - Under `Direct workspace tracing instrumentation`, specify `#[cfg(test)]` verification of `"payment_reconcile"` spans, `"payment_reconcile_outcome"` events, and setting-named events (`"idempotency_store.timing_policy.lease_duration_millis"`, `"payment_plan_params.max_lock_expiry_window_seconds"`, `"payment_plan_params.call_deadline_millis"`) exclusively via `telemetry_capture::capture::arm` (target `"payment_port::reconcile"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `XA-03@v2`, `LC-05@v2`, `LC-10@v2`, `BS28@v2`.
   - Version all **25** `reconcile_payment_lease` branches (`src/reconcile/mod.rs:91-191`) to `@v2`: `BRANCH-RECONCILE-UNSELECTED-MEMBER@v2`, `BRANCH-RECONCILE-INVALID-TIMESTAMPS@v2`, `BRANCH-RECONCILE-INVALID-EXPECTED-OUTCOME-FORM@v2`, `BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2`, `BRANCH-RECONCILE-STORE-RESUME-ERROR@v2`, `BRANCH-RECONCILE-STORE-RESUME-UNEXPECTED-OUTPUT@v2`, `BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY@v2`, `BRANCH-RECONCILE-INSPECT-LOCK-ERROR@v2`, `BRANCH-RECONCILE-MALFORMED-LOCK-SNAPSHOT@v2`, `BRANCH-RECONCILE-ESCALATE-CONTRADICTORY-ATTRIBUTES@v2`, `BRANCH-RECONCILE-ESCALATE-TIER-BELOW-MINIMUM@v2`, `BRANCH-RECONCILE-ESCALATE-ADVANCED-PAST-LOCK@v2`, `BRANCH-RECONCILE-ESCALATE-PRECONDITION-LOCK-ABSENT@v2`, `BRANCH-RECONCILE-OBSERVED-DEADLINE-ELAPSED@v2`, `BRANCH-RECONCILE-OBSERVED-COUNTERPARTY-OCCUPIED@v2`, `BRANCH-RECONCILE-OBSERVED-NO-EFFECT-PREMATURE-OR-REPLAY-ONLY@v2`, `BRANCH-RECONCILE-INVOKE-VALUE-REFUSAL-NO-EFFECT@v2`, `BRANCH-RECONCILE-INVOKE-REPLAYED-FAILURE-SETTLED@v2`, `BRANCH-RECONCILE-INVOKE-PAYMENT-ERROR-PROPAGATED@v2`, `BRANCH-RECONCILE-NON-CONFORMANT-SETTLEMENT-OUTPUT@v2`, `BRANCH-RECONCILE-STORE-SETTLE-ERROR@v2`, `BRANCH-RECONCILE-STORE-SETTLE-UNEXPECTED-OUTPUT@v2`, `BRANCH-RECONCILE-NON-CONFORMANT-RELEASED-CUSTODY@v2`, `BRANCH-RECONCILE-EXISTING-EXTERNAL-STATE-SETTLED@v2`, `BRANCH-RECONCILE-REEXECUTION-SETTLED@v2`.

3. **`packages/payment-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `PaymentPortSubstitute` `tracing` bullet, specify `#[cfg(test)]` verification of `"payment_port_substitute_invoke"` and `"payment_port_substitute_inspect_lock_status"` spans, outcome events, and setting-named `"payment_port_substitute_setting_event"` events (`"payment_plan_params.call_deadline_millis"`, `"payment_plan_params.max_lock_expiry_window_seconds"`) exclusively via `telemetry_capture::capture::arm` (target `"payment_port::port_substitute"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `LC-05@v2`, `LC-10@v2`, `RO-02@v2`, `XA-03@v2`, `BS28@v2`.
   - Version all **18** `IPaymentPort::invoke` (15) and `IPaymentPort::inspect_lock_status` (3) branches (`src/port_substitute/mod.rs:206-306`) to `@v2`: `BRANCH-INVOKE-PLAN-OR-MEMBER-INVALID@v2`, `BRANCH-INVOKE-UNBOUND-PAYMENT-ASSET@v2`, `BRANCH-INVOKE-OPERATION-MISMATCH@v2`, `BRANCH-INVOKE-OUTER-EDGE-SERVICE-STATE@v2`, `BRANCH-INVOKE-IDEMPOTENCY-CONFLICT-OR-SUPERSEDED-TOKEN@v2`, `BRANCH-INVOKE-FRESH-FORM-OR-RECEIPT-REFUSED@v2`, `BRANCH-INVOKE-FRESH-REPLAY-REFUSED@v2`, `BRANCH-INVOKE-CREATE-LOCK-REFUSED-OR-INSUFFICIENT-BALANCE@v2`, `BRANCH-INVOKE-CREATE-LOCK-SETTLED@v2`, `BRANCH-INVOKE-RELEASE-ON-DELIVERY-REFUSED@v2`, `BRANCH-INVOKE-RELEASE-ON-DELIVERY-SETTLED@v2`, `BRANCH-INVOKE-REFUND-ON-EXPIRY-REFUSED@v2`, `BRANCH-INVOKE-REFUND-ON-EXPIRY-SETTLED@v2`, `BRANCH-INVOKE-RESUME-BY-KEY-REFUSED-OR-REPLAYED-FAILURE@v2`, `BRANCH-INVOKE-RESUME-BY-KEY-SETTLED@v2`, `BRANCH-INSPECT-LOCK-INVALID-OR-UNAVAILABLE@v2`, `BRANCH-INSPECT-LOCK-ABSENT@v2`, `BRANCH-INSPECT-LOCK-PRESENT@v2`.

4. **Follow-on `revise` obligations (`call` and `reconcile` independently, then `port_substitute`):**
   - Add `telemetry_capture::capture::arm` assertions in `call/` (14 `@v2` branches), `reconcile/` (25 `@v2` branches + 3 setting-named events), and `port_substitute/` (18 `@v2` branches + 2 setting-named events), and update out-of-date `Covers:` headers across unit tests and doctests in all three folders.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/payment-port/src/call`, `packages/payment-port/src/reconcile`, `packages/payment-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `payment_port::{call,reconcile,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** **None.**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`payment_port::call`, `mod.rs:189`) and `packages/plan-orchestrator/src/completer` (`payment_port::reconcile`, `mod.rs:84`; `payment_port::port_substitute`, `mod.rs:121`).
- **Unaffected sibling and downstream folders on disk (zero references to `payment_port::{call,reconcile,port_substitute}`):**
  - **Built:** `packages/payment-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold` (`payment_port::{declaration,acceptance}` only).
- **Coupled revision set:** None (zero folder in `packages/payment-port` installs a local `tracing::Subscriber` or calls `set_global_default`; add no `Coupled:` line).
