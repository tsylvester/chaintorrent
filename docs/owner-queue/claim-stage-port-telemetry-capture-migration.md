# Migrate `claim-stage-port/{call,reconcile}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/claim-stage-port/src/call`, `packages/claim-stage-port/src/reconcile`
- **Held paths:** `packages/claim-stage-port/src/call`, `packages/claim-stage-port/src/reconcile`
- **Raised from:** `packages/claim-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/resolution-install-and-publish-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/resolution-install-and-publish-stage-ports.md` (`### Import: telemetry-capture`, heading line 19, `Consumed by` bullet line 21, and `Components` rows at lines 55–56) already declares `telemetry-capture` (`test-support`) on `claim-stage-port/call` and `claim-stage-port/reconcile`. All 6 folders of `packages/claim-stage-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`) are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing`), and `packages/claim-stage-port/Cargo.toml` has **zero** unused crate dependencies.
- **Defects verified across `packages/claim-stage-port`:**
  1. `packages/claim-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/claim-stage-port/src/call` (built):** Wraps all 11 `call_claim_stage` branches (`src/call/mod.rs:100-147`) inside `"claim_stage_call"` spans emitting `"claim_stage_call_succeeded"`, `"claim_stage_call_failed"`, and setting-named `"claim_stage_call_bound_refused"` (`governing_bound` `"max_claim_set_records"` / `"live_parameter_set_count"`) events with **zero** `telemetry_capture::capture::arm` assertions, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. **`packages/claim-stage-port/src/reconcile` (built):** Wraps all 15 `reconcile_claim_stage` branches (`src/reconcile/mod.rs:121-181`) inside `"claim_stage_reconcile"` spans emitting `"claim_stage_reconcile completed"` / `"claim_stage_reconcile failed"` outcome events and setting-named events (`"timing_policy.lease_duration_millis"`, `"timing_policy.retention_duration_millis"`) with **zero** `telemetry_capture::capture::arm` assertions, and `reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  - Zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, `rebuild_interest_cache`, warm-up loop, or capture-serialization lock exists anywhere in `packages/claim-stage-port`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/claim-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `packages/claim-stage-port/src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`)

1. **`packages/claim-stage-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `call_claim_stage` structured `tracing` instrumentation description, specify `#[cfg(test)]` verification of `"claim_stage_call"` spans, outcome events, and `"claim_stage_call_bound_refused"` setting-named events (`governing_bound` `"max_claim_set_records"` / `"live_parameter_set_count"`) exclusively via `telemetry_capture::capture::arm` (target `"claim_stage_port::call"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `PC-03@v2`, `PC-04@v2`, `PC-05@v2`, `PC-06@v2`, `PC-07@v2`, `CD-06@v2`, `LC-09@v2`, `X33@v2`.
   - Version all **11** `call_claim_stage` branches (`src/call/mod.rs:100-147`) to `@v2`: `BRANCH-CALL-DECLARATION-MEMBER-MISMATCH@v2`, `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-EXECUTION-SCOPE-MISMATCH@v2`, `BRANCH-CALL-FRESH-OPERATION-MISMATCH@v2`, `BRANCH-CALL-FRESH-BATCH-OR-SIDECAR-COUNT-MISMATCH@v2`, `BRANCH-CALL-FRESH-RECEIPT-ACCEPTANCE-REFUSED@v2`, `BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v2`, `BRANCH-CALL-FRESH-DISPATCH-ERROR@v2`, `BRANCH-CALL-RESUME-PLAN-PARITY-REFUSED@v2`, `BRANCH-CALL-RESUME-DISPATCH-SUCCESS@v2`, `BRANCH-CALL-RESUME-DISPATCH-ERROR@v2`.

2. **`packages/claim-stage-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` alongside the existing `#[cfg_attr(any(test, feature = "test-support"), ...)]` cross-reference.
   - Under `reconcile_claim_stage` direct workspace `tracing` instrumentation bullet, specify `#[cfg(test)]` verification of `"claim_stage_reconcile"` spans, outcome events, and setting-named events (`"timing_policy.lease_duration_millis"`, `"timing_policy.retention_duration_millis"`) exclusively via `telemetry_capture::capture::arm` (target `"claim_stage_port::reconcile"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `XA-03@v2`, `PC-03@v2`, `PC-04@v2`, `PC-05@v2`, `PC-06@v2`, `PC-07@v2`, `CD-06@v2`, `LC-09@v2`.
   - Version all **15** `reconcile_claim_stage` branches (`src/reconcile/mod.rs:121-181`) to `@v2`: `BRANCH-RECONCILE-ZERO-START-TIMESTAMP@v2`, `BRANCH-RECONCILE-UNSELECTED-OR-MISMATCHED-MEMBER@v2`, `BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2`, `BRANCH-RECONCILE-PAYLOAD-PLAN-MISMATCH@v2`, `BRANCH-RECONCILE-RESUME-STORE-ERROR-OR-UNEXPECTED-OUTPUT@v2`, `BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY@v2`, `BRANCH-RECONCILE-RECORDED-DEDUPLICATION-MISSING-OR-MISMATCH@v2`, `BRANCH-RECONCILE-OBSERVE-SETTLEMENT-ERROR@v2`, `BRANCH-RECONCILE-OBSERVED-OUTPUT-INVALID@v2`, `BRANCH-RECONCILE-OBSERVED-OUTPUT-SETTLED@v2`, `BRANCH-RECONCILE-OBSERVED-REFUSAL-INVALID@v2`, `BRANCH-RECONCILE-OBSERVED-REFUSAL-SETTLED@v2`, `BRANCH-RECONCILE-UNRECORDED-REEXECUTE-ERROR@v2`, `BRANCH-RECONCILE-UNRECORDED-REEXECUTE-AND-SETTLE@v2`, `BRANCH-RECONCILE-SETTLE-STORE-ERROR-OR-UNEXPECTED-OUTPUT@v2`.

3. **Follow-on `revise` obligations (`call` and `reconcile` independently):**
   - Add `telemetry_capture::capture::arm` assertions in `call/` (all 11 `@v2` branches) and `reconcile/` (all 15 `@v2` branches + 2 setting-named events), and update out-of-date `Covers:` headers across unit tests and doctests in both folders.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/claim-stage-port/src/call`, `packages/claim-stage-port/src/reconcile`.
- **Existing downstream folders on disk cross-referencing `claim_stage_port::{call,reconcile}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** **None.**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`claim_stage_port::call`, `mod.rs:57`) and `packages/plan-orchestrator/src/completer` (`claim_stage_port::reconcile`, `mod.rs:28`).
- **Unaffected sibling and downstream folders on disk (zero references to `claim_stage_port::{call,reconcile}`):**
  - **Built:** `packages/claim-stage-port/src/{declaration,error,port,acceptance}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`; `packages/settings-catalogue` does not depend on `claim-stage-port`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold` (`claim_stage_port::{declaration,acceptance}` only).
- **Coupled revision set:** None (zero folder in `packages/claim-stage-port` installs a local `tracing::Subscriber` or calls `set_global_default`; add no `Coupled:` line).
