# Migrate `artifact-verifier-port/{call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/artifact-verifier-port/src/call`, `packages/artifact-verifier-port/src/port_substitute`
- **Held paths:** `packages/artifact-verifier-port/src/call`, `packages/artifact-verifier-port/src/port_substitute`
- **Raised from:** `packages/artifact-verifier-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/host-and-stage-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/host-and-stage-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `artifact-verifier-port/call` and `artifact-verifier-port/port_substitute` (`SI-04`, `IC-02`, `XA-08`, `S30`; `RO-04`, `RO-05`, `XA-07` belong to `telemetry-capture` per `docs/planning/technical-requirements.md` line 64). All 6 folders of `packages/artifact-verifier-port` are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing` and require zero edits), and `packages/artifact-verifier-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified in `packages/artifact-verifier-port`:**
  1. `packages/artifact-verifier-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/artifact-verifier-port/src/call` (built):** `src/call/test_telemetry_harness.rs` defines a local `RecordingSubscriber` (`impl Subscriber`), calls `set_global_default` / `set_default` / `rebuild_interest_cache()`, and runs a 256-iteration `yield_now()` warm-up loop, omits telemetry assertions on 3 of the 5 `call_artifact_verifier` branches, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/artifact-verifier-port/src/port_substitute` (built):** Emits `artifact_verifier_port_substitute` spans, outcome events, outer-edge `service_mode` warning events, and setting-named bound warning events with zero `#[cfg(test)]` `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/artifact-verifier-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `port_substitute`)

1. **`packages/artifact-verifier-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `Direct observability and async safety on call_artifact_verifier`, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` with zero local subscriber, warm-up loop, or harness.
   - Version `Requirements:` tags `SI-04` -> `SI-04@v2`, `IC-02` -> `IC-02@v2`, `XA-08` -> `XA-08@v2`, `S30` -> `S30@v2`.
   - Version all 5 `call_artifact_verifier` branches to `@v2` (`BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-RECEIPT-SLOT-FORM-REFUSED@v2`, `BRANCH-CALL-RECEIPT-STAGE-POLICY-REFUSED@v2`, `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-VERIFIED-ATTESTATION-EMITTED@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

2. **`packages/artifact-verifier-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `InMemoryArtifactVerifierPortSubstitute`, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags `SI-04` -> `SI-04@v2`, `IC-02` -> `IC-02@v2`, `XA-08` -> `XA-08@v2`, `S30` -> `S30@v2`.
   - Version all 12 `IArtifactVerifierPort::verify_artifact` branches to `@v2` (`BRANCH-VERIFY-RECEIPT-SLOT-FORM-REFUSED@v2`, `BRANCH-VERIFY-RECEIPT-STAGE-POLICY-REFUSED@v2`, `BRANCH-VERIFY-OUTER-EDGE-PRE-EFFECT-FAILURE@v2`, `BRANCH-VERIFY-KEY-PAYLOAD-MISMATCH@v2`, `BRANCH-VERIFY-KEY-TABLE-CAPACITY-REACHED@v2`, `BRANCH-VERIFY-RECEIPT-DECODE-VALUE-REFUSAL@v2`, `BRANCH-VERIFY-STAGE-BYTE-CEILING-REFUSED@v2`, `BRANCH-VERIFY-PLATFORM-DOWNGRADE-OR-CROSS-SLOT-REFUSED@v2`, `BRANCH-VERIFY-SIGNER-TRUST-OR-REVOCATION-REFUSED@v2`, `BRANCH-VERIFY-FORGED-SIGNATURE-OR-PROVENANCE-REFUSED@v2`, `BRANCH-VERIFY-ATTESTATION-CLOCK-OR-COMMIT-GUARD@v2`, `BRANCH-VERIFY-AUTHENTIC-ATTESTATION-EMITTED@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

3. **Follow-on `revise` obligations (`call`, then `port_substitute`):**
   - In `call`: delete `src/call/test_telemetry_harness.rs` and remove `#[cfg(test)] mod test_telemetry_harness;` from `call/mod.rs`, prove all 5 `@v2` branches via `telemetry_capture::capture::arm`, and update all out-of-date `Covers:` headers in `call/` unit tests and doctests.
   - In `port_substitute`: prove all 12 `@v2` branches via `telemetry_capture::capture::arm` and update all out-of-date `Covers:` headers in `port_substitute/` unit tests and doctests.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/artifact-verifier-port/src/call`, `packages/artifact-verifier-port/src/port_substitute`.
- **Unaffected sibling & downstream folders on disk:**
  - **Built sibling folders:** `packages/artifact-verifier-port/src/{declaration,error,port,acceptance}` (zero `tracing` emission).
  - **Downstream folders on disk:** `packages/plan-orchestrator/src/saga_runner` (**plan-only** on `HEAD`, cross-references `artifact_verifier_port::call`; built `packages/settings-catalogue/src/{declaration,admission}` and `packages/plan-orchestrator/src/plan_intake` plus plan-only `packages/settings-catalogue/src/catalogue`, `packages/plan-orchestrator/src/{declaration_graph,fold}` reference only `artifact_verifier_port::{declaration,error,port,acceptance}`, not `call` or `port_substitute`; `adapter-artifact-verifier-*` packages are not yet framed on disk).
- **Coupled revision set:** None (`port_substitute` has zero local `tracing::Subscriber`, and `call` revises ahead of `port_substitute` in dependency order; add no `Coupled:` line).
