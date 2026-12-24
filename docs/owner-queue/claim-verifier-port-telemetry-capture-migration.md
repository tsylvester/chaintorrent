# Migrate `claim-verifier-port/{call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/claim-verifier-port/src/call`, `packages/claim-verifier-port/src/port_substitute`
- **Held paths:** `packages/claim-verifier-port/src/call`, `packages/claim-verifier-port/src/port_substitute`
- **Raised from:** `packages/claim-verifier-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/settlement-and-claim-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/settlement-and-claim-ports.md` lines 19–21 (`### Import: telemetry-capture`) and lines 57–58 (Components table) already declare `telemetry-capture` (`test-support`) on `claim-verifier-port/call` and `claim-verifier-port/port_substitute`. All 6 folders of `packages/claim-verifier-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `port_substitute`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/claim-verifier-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/claim-verifier-port`:**
  1. `packages/claim-verifier-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/claim-verifier-port/src/call` (built):** `src/call/test_harness.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default(IdleInterestSubscriber)` and `with_default` inside `capture_telemetry`, and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. **`packages/claim-verifier-port/src/port_substitute` (built):** `src/port_substitute/test_harness.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default(IdleInterestSubscriber)` and `with_default` inside `capture_telemetry`, asserts telemetry on only 1 of 14 `IClaimVerifierPort::invoke` branches and 1 of 8 `run_claim_verifier_port_contract` branches, and `src/port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  - Because both `src/call/test_harness.rs` and `src/port_substitute/test_harness.rs` call `set_global_default(IdleInterestSubscriber)` in the shared `claim-verifier-port` unit-test binary, `{call, port_substitute}` form a coupled revision set.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/claim-verifier-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `port_substitute`)

1. **`packages/claim-verifier-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"claim_verifier_port.call_claim_verifier"` spans and `INFO`/`WARN` outcome events exclusively via `telemetry_capture::capture::arm` (target `"claim_verifier_port::call"`, bounded `max_records`, zero local subscriber or harness).
   - Add ``//! Coupled: `crate::port_substitute` `` (removed by coupled `revise`).
   - Version `Requirements:` tags `PC-03@v2`, `PC-04@v2`, `PC-06@v2`, `PC-07@v2`, `XA-11@v2`, `X33@v2`.
   - Version all 3 `call_claim_verifier` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-MEMBER-DISPATCH-SUCCESS@v2`, `BRANCH-CALL-MEMBER-DISPATCH-ERROR@v2`.

2. **`packages/claim-verifier-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"claim_verifier_port_substitute.invoke"` and `"claim_verifier_port.run_claim_verifier_port_contract"` spans and outcome events exclusively via `telemetry_capture::capture::arm` (target `"claim_verifier_port::port_substitute"`, bounded `max_records`, zero local subscriber or harness).
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Version `Requirements:` tags `PC-03@v2`, `PC-04@v2`, `PC-06@v2`, `PC-07@v2`, `XA-11@v2`, `X33@v2`.
   - Version all 14 `IClaimVerifierPort::invoke` branches to `@v2`: `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-REFUSED@v2`, `BRANCH-INVOKE-OUTER-EDGE-PRE-EFFECT-FAILURE@v2`, `BRANCH-INVOKE-TLS-PROFILE-DECODE-FAILED@v2`, `BRANCH-INVOKE-REQUEST-UPSTREAM-OR-PROOF-REFUSED@v2`, `BRANCH-INVOKE-REQUEST-SIGNING-KEY-OR-NONCE-REFUSED@v2`, `BRANCH-INVOKE-REQUEST-VOUCHER-ISSUED@v2`, `BRANCH-INVOKE-QUERY-KEYS-EMPTY@v2`, `BRANCH-INVOKE-QUERY-KEYS-RETURNED@v2`, `BRANCH-INVOKE-VERIFY-DECODE-OR-METADATA-REFUSED@v2`, `BRANCH-INVOKE-VERIFY-KEY-LOOKUP-OR-COMMITMENT-REFUSED@v2`, `BRANCH-INVOKE-VERIFY-KEY-STATUS-OR-WINDOW-REFUSED@v2`, `BRANCH-INVOKE-VERIFY-NONCE-REPLAYED@v2`, `BRANCH-INVOKE-VERIFY-SIGNATURE-FAILED@v2`, `BRANCH-INVOKE-VERIFY-VOUCHER-VERIFIED@v2`.
   - Version all 8 `run_claim_verifier_port_contract` branches to `@v2`: `BRANCH-PORT-CONTRACT-EMPTY-OR-INCOMPLETE-COVERAGE@v2`, `BRANCH-PORT-CONTRACT-CONSUMER-FAILED@v2`, `BRANCH-PORT-CONTRACT-KEY-QUERY-FAILED@v2`, `BRANCH-PORT-CONTRACT-ROUND-TRIP-ISSUE-OR-VERIFY-FAILED@v2`, `BRANCH-PORT-CONTRACT-ROUND-TRIP-REPLAY-FAILED@v2`, `BRANCH-PORT-CONTRACT-KEY-LIFECYCLE-FAILED@v2`, `BRANCH-PORT-CONTRACT-OUTER-EDGE-REFUSAL-FAILED@v2`, `BRANCH-PORT-CONTRACT-ALL-SECTIONS-VERIFIED@v2`.

3. **Follow-on coupled `revise` obligations (`{call, port_substitute}`):**
   - Remove all local subscriber/capture items from both `src/call/test_harness.rs` and `src/port_substitute/test_harness.rs`, migrate `call` and `port_substitute` onto `telemetry_capture::capture::arm` covering all `@v2` branches, update out-of-date `Covers:` headers, and remove the mutual `//! Coupled:` lines from both `mod.rs` files.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/claim-verifier-port/src/call`, `packages/claim-verifier-port/src/port_substitute`.
- **Existing downstream folders on disk referencing edited folders (`claim_verifier_port::call`; unaffected):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`src/saga_runner/mod.rs:62`).
- **Unaffected sibling and other downstream folders:**
  - **Built:** `packages/claim-verifier-port/src/{declaration,error,port,acceptance}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/claim-verifier-port/fuzz/fuzz_targets/declaration.rs`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold`.
- **Coupled revision set:** **Yes — `{packages/claim-verifier-port/src/call, packages/claim-verifier-port/src/port_substitute}`**.
