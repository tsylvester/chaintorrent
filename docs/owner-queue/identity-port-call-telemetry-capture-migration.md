# Add `telemetry-capture/capture` Assertions to `identity-port/call` Tests

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/identity-port/src/call`
- **Held paths:** `packages/identity-port/src/call`
- **Raised from:** `packages/identity-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/custody-and-identity-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/custody-and-identity-ports.md` lines 19–21 (`### Import: telemetry-capture`) and line 55 (Components table) already declare `telemetry-capture` (`test-support`) on `identity-port/call`. All 5 folders of `packages/identity-port` (`declaration`, `error`, `port`, `acceptance`, `call`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/identity-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/identity-port`:**
  1. `packages/identity-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/identity-port/src/call` (built):** `src/call/mod.rs` and `src/call/telemetry.rs` emit `"identity_port.call_identity"` spans and `WARN`/`INFO` structured outcome events across all 3 `call_identity` branches with **zero** `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/identity-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `protocol-products`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder (`call`)

1. **`packages/identity-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `call_identity`, specify `#[cfg(test)]` verification of `"identity_port.call_identity"` spans and `WARN`/`INFO` structured outcome events exclusively via `telemetry_capture::capture::arm` (target `"identity_port::call"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `IW-01@v2`, `IW-03@v2`, `PC-01@v2`, `PC-02@v2`, `S42@v2`.
   - Version all 3 `call_identity` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-MEMBER-SUCCESS@v2`, `BRANCH-CALL-MEMBER-ERROR@v2`.

2. **Follow-on `revise` obligations (`call`):**
   - Add `telemetry_capture::capture::arm` assertions in `src/call/test.rs` across all 3 `@v2` `call_identity` branches, and update out-of-date `Covers:` headers in unit tests and doctests across `call/`.

## Reach and Coupled Revision Set

- **Affected built folder:** `packages/identity-port/src/call`.
- **Existing downstream folders on disk referencing `identity_port::call` (unaffected):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner`.
- **Unaffected sibling and other downstream folders:**
  - **Built:** `packages/identity-port/src/{declaration,error,port,acceptance}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/identity-port/fuzz/fuzz_targets/declaration.rs`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold`.
- **Coupled revision set:** None (single affected folder; add no `Coupled:` line).
