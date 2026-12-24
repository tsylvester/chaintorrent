# Migrate `publisher-proof-port/call` Tests to `telemetry-capture/capture` and Remove Stale `publisher-proof-port/port_substitute` Edge

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/publisher-proof-port/src/call`, `docs/planning/dependency-map/settlement-and-claim-ports.md`
- **Held paths:** `packages/publisher-proof-port/src/call`, `docs/planning/dependency-map/settlement-and-claim-ports.md`
- **Raised from:** `packages/publisher-proof-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/settlement-and-claim-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/settlement-and-claim-ports.md` (`### Import: telemetry-capture` lines 18–20 and Components table line 51) declares `telemetry-capture` (`test-support`) on `publisher-proof-port/call`, and also lists a stale `telemetry-capture` (`test-support`) edge on `publisher-proof-port/port_substitute` (lines 20 and 52) even though `packages/publisher-proof-port/src/port_substitute` emits **zero** `tracing` spans/events. All 6 folders of `packages/publisher-proof-port` are **built** on disk (`declaration`, `error`, `port`, `acceptance`, and `port_substitute` emit zero `tracing`), and `packages/publisher-proof-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified in `packages/publisher-proof-port` and `docs/planning/dependency-map/settlement-and-claim-ports.md`:**
  1. `packages/publisher-proof-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/publisher-proof-port/src/call` (built):** `src/call/test_telemetry.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default(IdleInterestSubscriber)` and `with_default` inside `capture_telemetry`, omits telemetry assertions on 9 of the 12 instrumented `call_publisher_proof` branches, and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. `docs/planning/dependency-map/settlement-and-claim-ports.md` lines 20 and 52 carry a stale `telemetry-capture` (`test-support`) edge on `publisher-proof-port/port_substitute`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/settlement-and-claim-ports.md`:**
  1. Line 20 (`### Import: telemetry-capture`): update `- **Consumed by (\`dev-dependencies\` / \`test-support\` only):**` from `` `{payment,submission,publisher-proof,claim-verifier}-port/{call,port_substitute}`, `{payment,submission}-port/reconcile` `` to `` `{payment,submission,claim-verifier}-port/{call,port_substitute}`, `publisher-proof-port/call`, `{payment,submission}-port/reconcile` ``.
  2. Line 52 (`publisher-proof-port/port_substitute` row): remove ``, [telemetry-capture](#import-telemetry-capture) (`test-support`)`` from `Depends on`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/publisher-proof-port/Cargo.toml`:** Add strictly under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/publisher-proof-port/src/call`

1. **`packages/publisher-proof-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"publisher_proof.call"` spans and structured outcome events exclusively via `telemetry_capture::capture::arm` targeting `"publisher_proof_port::call"` with zero local subscriber or harness.
   - Version `Requirements:` tags `PC-01@v2`, `PC-02@v2`, `PC-03@v2`.
   - Version all 12 `call_publisher_proof` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-DECLARATION-KEY-MISMATCH@v2`, `BRANCH-CALL-ACCEPTANCE-BELOW-MINIMUM-STRENGTH@v2`, `BRANCH-CALL-ACCEPTANCE-PROVENANCE-REQUIRED@v2`, `BRANCH-CALL-ACCEPTANCE-VALIDITY-WINDOW-EXCEEDS-LIMIT@v2`, `BRANCH-CALL-ACCEPTANCE-PROOF-CLASS-MISMATCH@v2`, `BRANCH-CALL-ACCEPTANCE-AUTHORITY-POSTURE-MISMATCH@v2`, `BRANCH-CALL-ACCEPTANCE-PRINCIPAL-FORM-MISMATCH@v2`, `BRANCH-CALL-ACCEPTANCE-UNDECLARED-EVIDENCE-FORM@v2`, `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-EMITTED-VERDICT-FORM-MISMATCH@v2`, `BRANCH-CALL-VERIFIED-VERDICT-RETURNED@v2`.

2. **Follow-on `revise` obligations (`call`):**
   - Delete `src/call/test_telemetry.rs` (relocating `poll_ready` into `src/call/test_harness.rs`, removing `#[cfg(test)] mod test_telemetry;` from `src/call/mod.rs`, and removing `capture_telemetry` from `src/call/test_harness.rs`), migrate `test_call.rs` and `test_call_dispatch.rs` onto `telemetry_capture::capture::arm` covering all 12 `@v2` branches, and synchronize out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folder:** `packages/publisher-proof-port/src/call`.
- **Existing downstream folders on disk cross-referencing `publisher_proof_port::call` (unaffected):**
  - **Built:** `packages/publisher-proof-port/src/port_substitute` (zero `telemetry-capture` references; matches updated `settlement-and-claim-ports.md` line 52).
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner`.
- **Unaffected sibling and other downstream folders:**
  - **Built:** `packages/publisher-proof-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`, `packages/publisher-proof-port/fuzz`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/{fold,completer}`.
- **Coupled revision set:** None (single affected built folder; add no `Coupled:` line).
