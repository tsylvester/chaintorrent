# Migrate `at-rest-cipher-port/{call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/at-rest-cipher-port/src/call`, `packages/at-rest-cipher-port/src/port_substitute`
- **Held paths:** `packages/at-rest-cipher-port/src/call`, `packages/at-rest-cipher-port/src/port_substitute`
- **Raised from:** `packages/at-rest-cipher-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/process-and-custody-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `at-rest-cipher-port/call` and `at-rest-cipher-port/port_substitute` (`CR-07`, `IW-05`; `RO-04`, `RO-05`, `XA-07` belong to `telemetry-capture` per `docs/planning/technical-requirements.md` line 64). All 6 folders of `packages/at-rest-cipher-port` are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing` and require zero edits), zero local `tracing::Subscriber` implementations exist in `packages/at-rest-cipher-port`, and `packages/at-rest-cipher-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified in `packages/at-rest-cipher-port`:**
  1. `packages/at-rest-cipher-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/at-rest-cipher-port/src/call` (built):** Emits `at_rest_cipher_call` spans and outcome events (`dispatch.rs`) with zero `#[cfg(test)]` `telemetry_capture::capture::arm` assertions, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/at-rest-cipher-port/src/port_substitute` (built):** Emits `at_rest_cipher_substitute_invoke` spans, outcome events, and setting-named `warn!` events (`governed_setting = "call_deadline"`, `governed_setting = "max_tracked_ciphertexts"`) with zero `#[cfg(test)]` `telemetry_capture::capture::arm` assertions, and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/at-rest-cipher-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `port_substitute`)

1. **`packages/at-rest-cipher-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `call_at_rest_cipher` instrumentation prose, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` with zero local subscriber or harness.
   - Version `Requirements:` tags `CR-07` -> `CR-07@v2` and `IW-05` -> `IW-05@v2`.
   - Version all 7 `call_at_rest_cipher` branches to `@v2` (`BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-ZERO-START-TIMESTAMP-REFUSED@v2`, `BRANCH-CALL-EXPECTED-SLOTS-REFUSED@v2`, `BRANCH-CALL-FRESH-RECEIPT-SLOT-MISMATCH@v2`, `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH@v2`, `BRANCH-CALL-SUCCESS@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

2. **`packages/at-rest-cipher-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `InMemoryAtRestCipherPort` instrumentation prose, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tag `CR-07` -> `CR-07@v2`.
   - Version all 15 `<InMemoryAtRestCipherPort as IAtRestCipherPort>::invoke` branches to `@v2` (`BRANCH-INVOKE-ZERO-START-TIMESTAMP-REFUSAL@v2`, `BRANCH-INVOKE-LOCK-POISONED@v2`, `BRANCH-INVOKE-OUTER-EDGE-PRE-EFFECT-REFUSAL@v2`, `BRANCH-INVOKE-OUTER-EDGE-AMBIGUOUS-IN-FLIGHT@v2`, `BRANCH-INVOKE-DECLARATION-OR-RECEIPT-SLOT-MISMATCH@v2`, `BRANCH-INVOKE-UNSUPPORTED-RESUME-BY-KEY@v2`, `BRANCH-INVOKE-SEAL-VALUE-REFUSAL@v2`, `BRANCH-INVOKE-SEAL-CAPACITY-OR-NONCE-EXHAUSTED@v2`, `BRANCH-INVOKE-SEAL-SUCCESS@v2`, `BRANCH-INVOKE-OPEN-ALREADY-CLAIMED-SINGLE-USE@v2`, `BRANCH-INVOKE-OPEN-AUTH-ERASURE-OR-DECODE-REFUSAL@v2`, `BRANCH-INVOKE-OPEN-SUCCESS@v2`, `BRANCH-INVOKE-ERASE-VALIDATION-OR-AUTH-REFUSAL@v2`, `BRANCH-INVOKE-ERASE-IDEMPOTENT-SUCCESS@v2`, `BRANCH-INVOKE-OUTER-EDGE-SETTLED-POST-EFFECT-FAULT@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

3. **Follow-on `revise` obligations (`call`, `port_substitute`):**
   - Add `telemetry_capture::capture::arm` assertions in `call/` covering all 7 `@v2` branches and in `port_substitute/` covering all 15 `@v2` branches, and update all out-of-date `Covers:` headers across unit tests and doctests in both folders.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/at-rest-cipher-port/src/call`, `packages/at-rest-cipher-port/src/port_substitute`.
- **Unaffected sibling & downstream folders on disk:**
  - **Built sibling folders:** `packages/at-rest-cipher-port/src/{declaration,error,port,acceptance}` (zero `tracing` emission).
  - **Downstream folders on disk cross-referencing `at_rest_cipher_port::{call,port_substitute}`:** `packages/adapter-at-rest-cipher-aes-gcm/src/adapter` (**built**, post-commit cross-reference `validate` per `roles.md`; zero code/signature changes) and `packages/plan-orchestrator/src/saga_runner` (**plan-only** on `HEAD`, `mod.rs` only).
- **Coupled revision set:** None (zero local `tracing::Subscriber` in either folder; add no `Coupled:` line).
