# Migrate `transport-port/{call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/transport-port/src/call`, `packages/transport-port/src/port_substitute`
- **Held paths:** `packages/transport-port/src/call`, `packages/transport-port/src/port_substitute`
- **Raised from:** `packages/transport-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/ledger-and-swarm-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/ledger-and-swarm-ports.md` (`### Import: telemetry-capture` lines 18–20 and Components table lines 64–65) already declares `telemetry-capture` (`test-support`) on both `transport-port/call` and `transport-port/port_substitute`. All 6 folders of `packages/transport-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `port_substitute`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/transport-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified in `packages/transport-port`:**
  1. `packages/transport-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/transport-port/src/call` (built):** `src/call/test_telemetry_harness.rs` defines local `RecordingSubscriber`, calls `set_global_default`, `set_default`, and `rebuild_interest_cache()`, runs a 256-iteration `yield_now()` warm-up loop, omits telemetry assertions on 4 of the 6 `call_transport` branches, and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. **`packages/transport-port/src/port_substitute` (built):** `TransportPortSubstitute::invoke` (10 branches) and `run_transport_port_contract` (6 branches) emit spans and structured outcome/corruption/interruption events with zero `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `src/port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/transport-port/Cargo.toml`:** Add strictly under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `port_substitute`)

1. **`packages/transport-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"transport_port.call"` spans and structured outcome events exclusively via `telemetry_capture::capture::arm` targeting `"transport_port::call"` with zero local subscriber, warm-up loop, or harness.
   - Version `Requirements:` tag `SW-01@v2` -> `SW-01@v3`.
   - Version all 6 `call_transport` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-INPUT-ENVELOPE-FORM-MISMATCH@v2`, `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-OUTPUT-ENVELOPE-FORM-MISMATCH@v2`, `BRANCH-CALL-OUTPUT-CONFORMANCE-OR-BINDING-REFUSAL@v2`, `BRANCH-CALL-DISPATCH-SUCCESS@v2`.

2. **`packages/transport-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"transport_port_substitute_invoke"` and `"run_transport_port_contract"` spans and structured outcome/corruption/interruption events exclusively via `telemetry_capture::capture::arm` targeting `"transport_port::port_substitute"`.
   - Version `Requirements:` tags `SW-01@v2` -> `SW-01@v3`, `EC-02@v2` -> `EC-02@v3`.
   - Version all 10 `TransportPortSubstitute::invoke` branches: `BRANCH-INVOKE-HOLDER-SCOPE-REFUSAL@v2`, `BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSAL@v2`, `BRANCH-INVOKE-INPUT-RECEIPT-VALIDATION-REFUSAL@v2`, `BRANCH-INVOKE-OUTER-EDGE-SERVICE-FAULT@v2`, `BRANCH-INVOKE-TRANSLATE-ROOT-TO-LOCATOR@v2`, `BRANCH-INVOKE-CORRUPTED-PIECE-MERKLE-REFUSAL@v2`, `BRANCH-INVOKE-DISCONNECT-AT-VERIFIED-BOUNDARY@v2`, `BRANCH-INVOKE-STAGE-VERIFIED-OBJECT-FOR-SEEDING@v2`, `BRANCH-INVOKE-ACQUIRE-UNSEEDED-OR-MISSING-PIECE-INTERRUPTED@v2`, `BRANCH-INVOKE-ACQUIRE-VERIFIED-PIECES-SUCCESS@v3`.
   - Version all 6 `run_transport_port_contract` branches: `BRANCH-PORT-CONTRACT-PRECONDITION-REFUSAL@v2`, `BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-FAILURE@v2`, `BRANCH-PORT-CONTRACT-TRANSLATION-OR-MULTI-HOMED-VIOLATION@v3`, `BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v3`, `BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v3`, `BRANCH-PORT-CONTRACT-VERIFIED@v3`.

3. **Follow-on `revise` obligations (`call` → `port_substitute`):**
   - Delete `src/call/test_telemetry_harness.rs` (and `#[cfg(test)] mod test_telemetry_harness;` from `src/call/mod.rs`), migrate `call` and `port_substitute` onto `telemetry_capture::capture::arm` covering all versioned branches, and synchronize out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/transport-port/src/call`, `packages/transport-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `transport_port::{call,port_substitute}` (unaffected):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner`.
- **Unaffected sibling and other downstream folders:**
  - **Built:** `packages/transport-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`, `packages/transport-port/fuzz`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/{fold,completer}`.
- **Coupled revision set:** None (`port_substitute` has zero local subscriber, and `call` revises ahead of `port_substitute`; add no `Coupled:` line).
