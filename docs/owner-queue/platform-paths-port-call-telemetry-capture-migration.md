# Migrate `platform-paths-port/call` Tests to `telemetry-capture/capture` and Remove Stale `platform-paths-port/port_substitute` Edge

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/platform-paths-port/src/call`, `docs/planning/dependency-map/host-and-stage-ports.md`
- **Held paths:** `packages/platform-paths-port/src/call`, `docs/planning/dependency-map/host-and-stage-ports.md`
- **Raised from:** `packages/platform-paths-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/host-and-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/host-and-stage-ports.md` (`### Import: telemetry-capture` lines 18–20 and Components table line 48) declares `telemetry-capture` (`test-support`) on `platform-paths-port/call`, and also lists a stale `telemetry-capture` (`test-support`) edge on `platform-paths-port/port_substitute` (lines 20 and 49) even though `packages/platform-paths-port/src/port_substitute` emits **zero** `tracing` spans/events. All 6 folders of `packages/platform-paths-port` are **built** on disk (`declaration`, `error`, `port`, `acceptance`, and `port_substitute` emit zero `tracing`), and `packages/platform-paths-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified in `packages/platform-paths-port` and `docs/planning/dependency-map/host-and-stage-ports.md`:**
  1. `packages/platform-paths-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/platform-paths-port/src/call` (built):** `call_platform_paths` instruments all 6 `call_platform_paths` branches inside `"platform_paths_port.call"` and emits structured outcome events with zero `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. `docs/planning/dependency-map/host-and-stage-ports.md` lines 20 and 49 carry a stale `telemetry-capture` (`test-support`) edge on `platform-paths-port/port_substitute`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/host-and-stage-ports.md`:**
  1. Line 20 (`### Import: telemetry-capture`): update `- **Consumed by (\`dev-dependencies\` / \`test-support\` only):**` from `` `{cipher,sidecar-stage}-port/call`, `{platform-paths,ipc,artifact-verifier}-port/{call,port_substitute}` `` to `` `{cipher,sidecar-stage,platform-paths}-port/call`, `{ipc,artifact-verifier}-port/{call,port_substitute}` ``.
  2. Line 49 (`platform-paths-port/port_substitute` row): remove ``, [telemetry-capture](#import-telemetry-capture) (`test-support`)`` from `Depends on`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/platform-paths-port/Cargo.toml`:** Add strictly under `[dev-dependencies]` (alphabetically after `protocol-products`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/platform-paths-port/src/call`

1. **`packages/platform-paths-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"platform_paths_port.call"` spans and structured outcome events exclusively via `telemetry_capture::capture::arm` targeting `"platform_paths_port::call"`.
   - Version `Requirements:` tags `SI-03@v2`, `SI-05@v2`, `ST-02@v2`.
   - Version all 6 `call_platform_paths` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-RECEIPT-INPUT-SLOT-FORM-REFUSAL@v2`, `BRANCH-CALL-STAGE-ACCEPTANCE-REFUSAL@v2`, `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-OUTPUT-RECEIPT-CONFORMANCE-REFUSAL@v2`, `BRANCH-CALL-DISCOVER-SIX-STORE-ROOTS-SUCCESS@v2`.

2. **Follow-on `revise` obligations (`call`):**
   - Add `telemetry_capture::capture::arm` assertions targeting `"platform_paths_port::call"` covering all 6 `@v2` branches, and synchronize out-of-date `Covers:` headers across `src/call/`.

## Reach and Coupled Revision Set

- **Affected built folder:** `packages/platform-paths-port/src/call`.
- **Existing downstream folders on disk cross-referencing `platform_paths_port::call` (unaffected):**
  - **Built:** `packages/platform-paths-port/src/port_substitute` (zero `telemetry-capture` references; matches updated `host-and-stage-ports.md` line 49).
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner`.
- **Unaffected sibling and other downstream folders:**
  - **Built:** `packages/platform-paths-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`, `packages/platform-paths-port/fuzz`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/{fold,completer}`.
- **Coupled revision set:** None (single affected built folder; add no `Coupled:` line).
