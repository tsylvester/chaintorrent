# Migrate `sidecar-stage-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/sidecar-stage-port/src/call`
- **Held paths:** `packages/sidecar-stage-port/src/call`
- **Raised from:** `packages/sidecar-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/host-and-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/host-and-stage-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `sidecar-stage-port/call`. All 6 folders of `packages/sidecar-stage-port` (`derivation_context`, `declaration`, `error`, `port`, `acceptance`, `call`) are **built** on disk (the first 5 emit zero `tracing`), and `packages/sidecar-stage-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/sidecar-stage-port`:**
  1. `packages/sidecar-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `packages/sidecar-stage-port/src/call/test_telemetry_harness.rs`, `test_telemetry.rs`, and `test_telemetry_refusals.rs` define local `IdleInterestSubscriber` and `CallTelemetrySubscriber`, call `set_global_default` / `with_default` / `rebuild_interest_cache()`, lock `TELEMETRY_CAPTURE_LOCK`, run a 64-iteration `yield_now()` loop in `ensure_telemetry_dispatch_anchor()`, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/sidecar-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`packages/sidecar-stage-port/src/call/mod.rs`)

1. Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
2. Under `call_sidecar_stage`, specify `#[cfg(test)]` verification of `"sidecar_stage_port.call"` spans (including `.await` suspension `enter_count`/`exit_count` via `CaptureGuard::{spans, events, finish}`) and `INFO`/`WARN` outcome events exclusively via `telemetry_capture::capture::arm` (target `"sidecar_stage_port::call"`, bounded `max_records`, zero local subscriber, lock, or warm-up loop).
3. Version `Requirements:` tags `CR-06@v2`, `CR-11@v2`.
4. Version all 7 instrumented `call_sidecar_stage` branches to `@v2`: `BRANCH-CALL-UNSELECTED-OR-MISMATCHED-MEMBER@v2`, `BRANCH-CALL-IDEMPOTENCY-SCOPE-OR-RESUME-REFUSAL@v2`, `BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSAL@v2`, `BRANCH-CALL-PRE-DISPATCH-ACCEPTANCE-REFUSAL@v2`, `BRANCH-CALL-PORT-MEMBER-ERROR-PROPAGATED@v2`, `BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH@v2`, `BRANCH-CALL-DISPATCH-SUCCESS@v2`.
5. **Follow-on `revise` obligations on `packages/sidecar-stage-port/src/call`:** Delete `src/call/test_telemetry_harness.rs` (or strip all local subscriber/lock/warm-up items if non-telemetry helpers remain, removing `mod test_telemetry_harness;` if empty), migrate `test_telemetry.rs` and `test_telemetry_refusals.rs` onto `telemetry_capture::capture::arm`, and update out-of-date `Covers:` headers across `call/` unit tests and doctests.

## Reach and Coupled Revision Set

- **Affected built folder:** `packages/sidecar-stage-port/src/call`.
- **Existing downstream folders on disk cross-referencing `sidecar_stage_port::call` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner`.
- **Unaffected sibling folders:** `packages/sidecar-stage-port/src/{derivation_context,declaration,error,port,acceptance}`.
- **Coupled revision set:** None (single affected folder; add no `Coupled:` line).
