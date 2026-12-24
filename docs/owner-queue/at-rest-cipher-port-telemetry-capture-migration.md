# Migrate `at-rest-cipher-port/{call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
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
  3. **`packages/at-rest-cipher-port/src/port_substitute` (built):** Emits `at_rest_cipher_substitute_invoke` spans, outcome events, and setting-named `warn!` events (`governed_setting = "call_deadline"` at `substitute.rs:290-293`, `governed_setting = "max_tracked_ciphertexts"` at `substitute_seal.rs:111-115`) with zero `#[cfg(test)]` `telemetry_capture::capture::arm` assertions, and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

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
   - Under `call_at_rest_cipher` instrumentation prose, specify `#[cfg(test)]` verification of `at_rest_cipher_call` spans and outcome events exclusively via `telemetry_capture::capture::arm` obeying every `docs/agents/standards/testing/tests/telemetry-capture.md` constraint: zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
   - Version `Requirements:` tags `CR-07` -> `CR-07@v2` and `IW-05` -> `IW-05@v2`.
   - Version all 7 `call_at_rest_cipher` branches to `@v2` (`BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-ZERO-START-TIMESTAMP-REFUSED@v2`, `BRANCH-CALL-EXPECTED-SLOTS-REFUSED@v2`, `BRANCH-CALL-FRESH-RECEIPT-SLOT-MISMATCH@v2`, `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH@v2`, `BRANCH-CALL-SUCCESS@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome` (with zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks).

2. **`packages/at-rest-cipher-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `InMemoryAtRestCipherPort` instrumentation prose:
     - Document both setting-named `warn!` events emitted inside the `at_rest_cipher_substitute_invoke` span alongside the completion and failure outcome events: `governed_setting = "call_deadline"` (`"at-rest cipher substitute pre-effect call deadline elapsed"`) when `service_state == AtRestSubstituteServiceState::PreEffectDeadlineElapsed` (`substitute.rs:290-293`), and `governed_setting = "max_tracked_ciphertexts"` (with `max_tracked_ciphertexts = self.max_tracked_ciphertexts`, `"at-rest cipher substitute tracked ciphertext bound reached"`) when `ciphertexts.len() >= self.max_tracked_ciphertexts` (`AtRestSubstituteMemberError::TrackedCapacityExhausted`, `substitute_seal.rs:111-115`).
     - Specify `#[cfg(test)]` verification of all spans, outcome events, and setting-named `warn!` events exclusively via `telemetry_capture::capture::arm` obeying every `docs/agents/standards/testing/tests/telemetry-capture.md` constraint: zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
   - Version `Requirements:` tag `CR-07` -> `CR-07@v2`.
   - Version all 15 `<InMemoryAtRestCipherPort as IAtRestCipherPort>::invoke` branches to `@v2` (`BRANCH-INVOKE-ZERO-START-TIMESTAMP-REFUSAL@v2`, `BRANCH-INVOKE-LOCK-POISONED@v2`, `BRANCH-INVOKE-OUTER-EDGE-PRE-EFFECT-REFUSAL@v2`, `BRANCH-INVOKE-OUTER-EDGE-AMBIGUOUS-IN-FLIGHT@v2`, `BRANCH-INVOKE-DECLARATION-OR-RECEIPT-SLOT-MISMATCH@v2`, `BRANCH-INVOKE-UNSUPPORTED-RESUME-BY-KEY@v2`, `BRANCH-INVOKE-SEAL-VALUE-REFUSAL@v2`, `BRANCH-INVOKE-SEAL-CAPACITY-OR-NONCE-EXHAUSTED@v2`, `BRANCH-INVOKE-SEAL-SUCCESS@v2`, `BRANCH-INVOKE-OPEN-ALREADY-CLAIMED-SINGLE-USE@v2`, `BRANCH-INVOKE-OPEN-AUTH-ERASURE-OR-DECODE-REFUSAL@v2`, `BRANCH-INVOKE-OPEN-SUCCESS@v2`, `BRANCH-INVOKE-ERASE-VALIDATION-OR-AUTH-REFUSAL@v2`, `BRANCH-INVOKE-ERASE-IDEMPOTENT-SUCCESS@v2`, `BRANCH-INVOKE-OUTER-EDGE-SETTLED-POST-EFFECT-FAULT@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome` (under the `telemetry-capture.md` prohibitions above), and explicitly documenting both setting-named `warn!` events in their governing branches:
     - **`BRANCH-INVOKE-OUTER-EDGE-PRE-EFFECT-REFUSAL@v2`:** Document emitting the setting-named `warn!` event (`governed_setting = "call_deadline"`, `"at-rest cipher substitute pre-effect call deadline elapsed"`) ahead of the failure outcome event when `service_state == AtRestSubstituteServiceState::PreEffectDeadlineElapsed`, and asserting both events in `Outcome` via `telemetry_capture::capture::arm`.
     - **`BRANCH-INVOKE-SEAL-CAPACITY-OR-NONCE-EXHAUSTED@v2`:** Document emitting the setting-named `warn!` event (`governed_setting = "max_tracked_ciphertexts"`, `max_tracked_ciphertexts = self.max_tracked_ciphertexts`, `"at-rest cipher substitute tracked ciphertext bound reached"`) ahead of the failure outcome event on `AtRestSubstituteMemberError::TrackedCapacityExhausted`, and asserting both events in `Outcome` via `telemetry_capture::capture::arm`.

3. **Follow-on `revise` obligations (`call`, `port_substitute`):**
   - Add `telemetry_capture::capture::arm` assertions in `call/` covering all 7 `@v2` branches (`at_rest_cipher_call` span and outcome events) and in `port_substitute/` covering all 15 `@v2` branches (`at_rest_cipher_substitute_invoke` span, outcome events, and both setting-named `warn!` events: `governed_setting = "call_deadline"` on `PreEffectDeadlineElapsed` under `BRANCH-INVOKE-OUTER-EDGE-PRE-EFFECT-REFUSAL@v2` and `governed_setting = "max_tracked_ciphertexts"` on `TrackedCapacityExhausted` under `BRANCH-INVOKE-SEAL-CAPACITY-OR-NONCE-EXHAUSTED@v2`).
   - Obey every `docs/agents/standards/testing/tests/telemetry-capture.md` prohibition across both folders: zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
   - Update all out-of-date `Covers:` headers across unit tests and doctests in both folders.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/at-rest-cipher-port/src/call`, `packages/at-rest-cipher-port/src/port_substitute` (`port_substitute` also cross-references `[`crate::call`]` and is updated in the same migration).
- **Downstream folders on disk entering post-commit cross-reference `validate` per `docs/agents/process/roles.md` (holding `Requirements:` tags and cross-referencing `at_rest_cipher_port::{call,port_substitute}`; zero code or signature changes):**
  - `packages/adapter-at-rest-cipher-aes-gcm/src/adapter` (**built**, `Requirements:` `CR-07`, `IW-05`; cross-references `[`at_rest_cipher_port::call`]` and `#[cfg_attr(any(test, feature = "test-support"), ...)]` `[`at_rest_cipher_port::port_substitute`]`).
  - `packages/adapter-idempotency-store-redb/src/adapter` (**built**, `Requirements:` `XA-03`, `CR-07`; cross-references `[`at_rest_cipher_port::call`]` in `mod.rs` and uses `at_rest_cipher_port::port_substitute` across `interface.rs` doctests, unit/contract tests, and `mod.rs` prose).
  - `packages/plan-orchestrator/src/saga_runner` (**plan-only** on `HEAD`, `mod.rs` only, `Requirements:` `XA-03`, `XA-04`, `SI-10`, `NF-R13`; cross-references `[`at_rest_cipher_port::call`]` and `#[cfg_attr(any(test, feature = "test-support"), ...)]` `[`at_rest_cipher_port::port_substitute`]`).
- **Unaffected sibling and downstream folders on disk (outside cross-reference `validate` reach for `call`/`port_substitute`):**
  - **Built sibling folders:** `packages/at-rest-cipher-port/src/{declaration,error,port,acceptance}` (zero `tracing` emission; do not cross-reference `crate::call` or `crate::port_substitute`).
  - **Downstream folders referencing only upstream `at_rest_cipher_port::{declaration,error,acceptance}`:** `packages/adapter-at-rest-cipher-aes-gcm/src/{settings,declaration,error}` (built), `packages/adapter-idempotency-store-redb/src/{declaration,error}` (built), and `packages/plan-orchestrator/src/{declaration_graph,plan_intake,fold}` (plus `packages/first-finder-stage-port/src/declaration`, which contains only the string literal `"at_rest_cipher_port"` for `FirstFinderInnerFamilySelection::AtRestCipher` with no module cross-reference).
- **Coupled revision set:** None (zero local `tracing::Subscriber` in either folder; add no `Coupled:` line).
