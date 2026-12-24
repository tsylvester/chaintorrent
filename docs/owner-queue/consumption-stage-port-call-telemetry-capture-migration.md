# Migrate `consumption-stage-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/consumption-stage-port/src/call`
- **Held paths:** `packages/consumption-stage-port/src/call`
- **Raised from:** `packages/consumption-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/consumption-and-delivery-stage-ports.md` lines 19–21 (`### Import: telemetry-capture`) and line 37 (Components table) already declare `telemetry-capture` (`test-support`) on `consumption-stage-port/call`. All 5 folders of `packages/consumption-stage-port` (`declaration`, `error`, `port`, `acceptance`, `call`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/consumption-stage-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/consumption-stage-port`:**
  1. `packages/consumption-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/consumption-stage-port/src/call` (built):** `src/call/test_telemetry.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default(IdleInterestSubscriber)` and `with_default` inside `capture_call_telemetry` (re-exported by `src/call/test_support_port.rs`), and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/consumption-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder (`call`)

1. **`packages/consumption-stage-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `Direct tracing instrumentation and cancel safety`, specify `#[cfg(test)]` verification of `"consumption_stage_call"` spans, `INFO`/`WARN` outcome events, and setting-named bound events (`"MAX_DECRYPT_PIECE_RANGE_COUNT"`, `"max_batch_size"`, `"pending_settlement_backoff"`) exclusively via `telemetry_capture::capture::arm` (target `"consumption_stage_port::call"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `EC-03@v2`..`EC-08@v2`, `CR-01@v2`, `CR-04@v2`, `CR-07@v2`, `CR-08@v2`, `XA-06@v2`, `XA-10@v2`.
   - Version all 8 `call_consumption_stage` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-OPERATION-INPUT-MISMATCH@v2`, `BRANCH-CALL-SINGLE-USE-BATCH-EXCEEDS-MAX@v2`, `BRANCH-CALL-BATCH-OR-RANGE-OUT-OF-BOUNDS@v2`, `BRANCH-CALL-MEMBER-SUCCESS@v2`, `BRANCH-CALL-MEMBER-OUTPUT-OPERATION-MISMATCH@v2`, `BRANCH-CALL-MEMBER-ERROR@v2`, `BRANCH-CALL-MEMBER-RETRY-EXHAUSTED@v2`.

2. **Follow-on `revise` obligations (`call`):**
   - Delete `src/call/test_telemetry.rs` (and `#[cfg(test)] mod test_telemetry;` from `src/call/mod.rs`), moving `block_on_future` into `src/call/test_support_port.rs` and removing the `capture_call_telemetry` re-export; migrate `test_call_dispatch.rs` and `test_call_post_dispatch.rs` onto `telemetry_capture::capture::arm` across all 8 `@v2` branches; and update out-of-date `Covers:` headers across `call/` unit tests and doctests.

## Reach and Coupled Revision Set

- **Affected built folder:** `packages/consumption-stage-port/src/call`.
- **Existing downstream folders on disk referencing `consumption_stage_port::call` (unaffected):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`src/saga_runner/mod.rs:72`).
- **Unaffected sibling and other downstream folders:**
  - **Built:** `packages/consumption-stage-port/src/{declaration,error,port,acceptance}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold`.
- **Coupled revision set:** None (single affected folder; add no `Coupled:` line).
