# Migrate `ipc-port/{call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/ipc-port/src/call`, `packages/ipc-port/src/port_substitute`
- **Held paths:** `packages/ipc-port/src/call`, `packages/ipc-port/src/port_substitute`
- **Raised from:** `packages/ipc-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/host-and-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/host-and-stage-ports.md` (`### Import: telemetry-capture` lines 18–20 and Components table lines 54–55) already declares `telemetry-capture` (`test-support`) on both `ipc-port/call` and `ipc-port/port_substitute`. All 6 folders of `packages/ipc-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `port_substitute`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/ipc-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified in `packages/ipc-port`:**
  1. `packages/ipc-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/ipc-port/src/call` (built):** `call_ipc` instruments all 5 `call_ipc` branches inside `"ipc_port.call_ipc"` and emits structured outcome and bound/deadline events with zero `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. **`packages/ipc-port/src/port_substitute` (built):** `IpcPortSubstitute::invoke` instruments all 20 `invoke` branches inside `"ipc_port.port_substitute.invoke"` and emits structured outcome and setting/bound events with zero `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `src/port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/ipc-port/Cargo.toml`:** Add strictly under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `port_substitute`)

1. **`packages/ipc-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"ipc_port.call_ipc"` spans, structured outcome events, and bound/deadline setting fields exclusively via `telemetry_capture::capture::arm` targeting `"ipc_port::call"`.
   - Version `Requirements:` tags `XA-01@v2`, `XA-02@v2`, `XA-09@v2`.
   - Version all 5 `call_ipc` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-ZERO-OBSERVED-TIMESTAMP@v2`, `BRANCH-CALL-MEMBER-REFUSAL-OR-FAILURE-PROPAGATED@v2`, `BRANCH-CALL-MEMBER-SUCCESS-NON-PRESENCE@v2`, `BRANCH-CALL-MEMBER-SUCCESS-CONFIRMED-PRESENCE@v2`.

2. **`packages/ipc-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"ipc_port.port_substitute.invoke"` spans, structured outcome events, and setting/bound fields exclusively via `telemetry_capture::capture::arm` targeting `"ipc_port::port_substitute"`.
   - Version `Requirements:` tags `XA-01@v2`, `XA-02@v2`, `XA-09@v2`.
   - Version all 20 `IpcPortSubstitute::invoke` branches to `@v2`: `BRANCH-INVOKE-ZERO-OBSERVED-TIMESTAMP@v2`, `BRANCH-INVOKE-PRE-EFFECT-TRANSPORT-FAULT@v2`, `BRANCH-INVOKE-INBOUND-QUEUE-SATURATED@v2`, `BRANCH-INVOKE-DEADLINE-EXCEEDED@v2`, `BRANCH-INVOKE-PRE-PARSE-INBOUND-FRAME-BOUND-EXCEEDED@v2`, `BRANCH-INVOKE-RECEIPT-FORM-AND-DESCRIPTOR-REFUSALS@v2`, `BRANCH-INVOKE-RECEIPT-DECODE-CONFORMANCE-REFUSAL@v2`, `BRANCH-INVOKE-UNEXPECTED-OR-MISSING-PRESENCE-NONCE@v2`, `BRANCH-INVOKE-OPERATION-NOT-PERMITTED@v2`, `BRANCH-INVOKE-INSUFFICIENT-CALLER-AUTHORITY@v2`, `BRANCH-INVOKE-CONTROL-PRINCIPAL-IDENTITY-OR-AUTH-FAILED@v2`, `BRANCH-INVOKE-MUTATING-KEY-OR-FINGERPRINT-MISMATCH@v2`, `BRANCH-INVOKE-PRESENCE-BINDING-OR-TTL-REFUSAL@v2`, `BRANCH-INVOKE-PRESENCE-PROMPT-REJECTED@v2`, `BRANCH-INVOKE-OUTBOUND-FRAME-BOUND-OR-ENCODE-REFUSAL@v2`, `BRANCH-INVOKE-LEDGER-POISON-OR-COUNTER-OVERFLOW@v2`, `BRANCH-INVOKE-PRESENCE-NONCE-ALREADY-CLAIMED@v2`, `BRANCH-INVOKE-POST-CUSTODY-TRANSPORT-FAULT@v2`, `BRANCH-INVOKE-NON-PRESENCE-SUCCESS@v2`, `BRANCH-INVOKE-CONFIRMED-PRESENCE-SUCCESS@v2`.

3. **Follow-on `revise` obligations (`call` → `port_substitute`):**
   - Add `telemetry_capture::capture::arm` assertions covering all `@v2` branches in `call/` and `port_substitute/`, and synchronize out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/ipc-port/src/call`, `packages/ipc-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `ipc_port::{call,port_substitute}` (unaffected):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner`.
- **Unaffected sibling and other downstream folders:**
  - **Built:** `packages/ipc-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`, `packages/ipc-port/fuzz`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/{fold,completer}`.
- **Coupled revision set:** None (zero local subscriber in either folder; add no `Coupled:` line).
