# Migrate `pairing-stage-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/pairing-stage-port/src/call`
- **Held paths:** `packages/pairing-stage-port/src/call`
- **Raised from:** `packages/pairing-stage-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/custody-and-identity-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/custody-and-identity-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `pairing-stage-port/call`. All 5 folders of `packages/pairing-stage-port` (`declaration`, `error`, `port`, `acceptance`, `call`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/pairing-stage-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/pairing-stage-port`:**
  1. `packages/pairing-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `packages/pairing-stage-port/src/call/test_harness.rs` defines a local `ThreadRoutingTracingSubscriber`, calls `set_global_default` and `rebuild_interest_cache()`, wraps capture in `TracingCaptureGuard` (`test_call_dispatch.rs`), and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/pairing-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`packages/pairing-stage-port/src/call/mod.rs`)

1. Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
2. Under `Direct tracing observability on invoke_pairing_stage`, specify `#[cfg(test)]` verification of `"pairing_stage_call"` `INFO` spans and child `INFO`/`ERROR` outcome events exclusively via `telemetry_capture::capture::arm` (target `"pairing_stage_port::call"`, bounded `max_records`, zero local subscriber or harness).
3. Version `Requirements:` tags `IW-05@v2`, `XA-02@v2`, `X33@v2`.
4. Version all 3 instrumented `invoke_pairing_stage` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-SELECTED-MEMBER-SUCCESS@v2`, `BRANCH-CALL-SELECTED-MEMBER-ERROR-SURFACED@v2`.
5. **Follow-on `revise` obligations on `packages/pairing-stage-port/src/call`:** Strip `CapturedTraceRecord`, `CapturedTraceOutput`, `ThreadTraceCapture`, `ACTIVE_TRACE_CAPTURE`, `INSTALL_GLOBAL_TRACING_ROUTER`, `FieldCollector`, `ThreadRoutingTracingSubscriber`, `ensure_global_tracing_router`, and `TracingCaptureGuard` (plus unused `tracing::*` / `std` imports) from `src/call/test_harness.rs`, migrate `test_call_dispatch.rs` onto `telemetry_capture::capture::arm`, and update out-of-date `Covers:` headers across `call/` unit tests and doctests.

## Reach and Coupled Revision Set

- **Affected built folder:** `packages/pairing-stage-port/src/call`.
- **Existing downstream folders on disk cross-referencing `pairing_stage_port::call` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner`.
- **Unaffected sibling folders:** `packages/pairing-stage-port/src/{declaration,error,port,acceptance}`.
- **Coupled revision set:** None (single affected folder; add no `Coupled:` line).
