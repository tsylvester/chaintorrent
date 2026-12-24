# Migrate `kdf-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/kdf-port/src/call`
- **Held paths:** `packages/kdf-port/src/call`
- **Raised from:** `packages/kdf-port/src/call` (scheduled `telemetry-capture` migration on built Ring 2a ports per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/cryptographic-delivery-families.md`)

## Discovery Finding (Verified on Disk)

- **Built folder:** `packages/kdf-port/src/call` (`packages/kdf-port/Cargo.toml`, `packages/kdf-port/src/lib.rs`). Sibling built folders `declaration`, `error`, `port`, and `acceptance` contain zero `tracing` instrumentation, zero local subscribers, and no reverse dependency on `crate::call`.
- **Defects verified on disk:**
  1. `packages/kdf-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`, contrary to `docs/planning/dependency-map/cryptographic-delivery-families.md` (`kdf-port/call` depends on `[telemetry-capture](#import-telemetry-capture) (test-support)`), `docs/agents/standards/structure/boundaries/placement.md`, and `docs/agents/standards/testing/tests/telemetry-capture.md`.
  2. `packages/kdf-port/src/call/test_unselected_and_telemetry.rs` defines a local `ThreadRoutedTelemetrySubscriber` (`tracing::Subscriber`) with `GLOBAL_SUBSCRIBER_INSTALLED` (`set_global_default`), `THREAD_TELEMETRY_STORE`, and `TelemetryCaptureGuard`, used by 3 unit tests (`call_kdf_unselected_identifier_recovers_single_use_inputs_and_records_failure_telemetry` in `test_unselected_and_telemetry.rs`, and `call_kdf_surfaces_selected_member_family_refusal_and_opaque_source_intact` and `call_kdf_dispatches_selected_member_and_emits_secret_free_success_telemetry` in `test_call_dispatch.rs`).
  3. `packages/kdf-port/src/call/mod.rs` omits the `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` and omits the specification binding `#[cfg(test)]` instrumentation assertions exclusively to `telemetry_capture::capture::arm`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required (`docs/planning/dependency-map/cryptographic-delivery-families.md`, `foundation-and-core-primitives.md`, `milestones.md`, and `technical-requirements.md` already declare `telemetry-capture` in `dev-dependencies` / `test-support` only on `kdf-port/call`).

## Package Build-Manifest and Package-Root Updates Required

- **`packages/kdf-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, `packages/kdf-port/fuzz/Cargo.toml`, and `packages/kdf-port/src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/kdf-port/src/call`

Apply to `packages/kdf-port/src/call/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Immediately after the opening overview paragraph (before `//! Requirements:`), add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **`Requirements:` tags:** Version both assigned requirement tags to `@v2`:
   - `CR-05` -> `CR-05@v2`
   - `CR-11` -> `CR-11@v2`
   (Do not add `RO-04`, `RO-05`, or `XA-07`, which belong to `telemetry-capture/capture`.)
3. **Direct workspace `tracing` instrumentation surface bullet:** Append under `- Direct workspace tracing instrumentation surface:` that in `#[cfg(test)]` unit tests, spans (`"kdf_port.call"` on target `"kdf_port::call"`, level, fields, and enter/exit counts), structured outcome events (target, level, fields, and parent span identity), and zero secret leakage are captured and asserted exclusively via `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, bounded `max_records`, targeting `"kdf_port::call"`), with zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks (`CR-05@v2`, `CR-11@v2`).
4. **Versioned branch contract tags (`Branches (call_kdf)`):** Bump the 3 instrumentation-asserting `call_kdf` branch tags to `@v2` and record `#[cfg(test)]` verification via `telemetry_capture::capture::arm` over target `"kdf_port::call"` in each branch's `Outcome`:
   - `BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVERING-SINGLE-USE-INPUTS` -> `BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVERING-SINGLE-USE-INPUTS@v2`
   - `BRANCH-CALL-SELECTED-MEMBER-ERROR-SURFACED-INTACT` -> `BRANCH-CALL-SELECTED-MEMBER-ERROR-SURFACED-INTACT@v2`
   - `BRANCH-CALL-SELECTED-MEMBER-OUTPUT-EMITTED` -> `BRANCH-CALL-SELECTED-MEMBER-OUTPUT-EMITTED@v2`
   Keep all remaining 9 branch tags unchanged.
5. **Follow-on implementation obligations for `revise`:** Delete the local `ThreadRoutedTelemetrySubscriber` / `TelemetryCaptureGuard` infrastructure from `test_unselected_and_telemetry.rs`, migrate all 3 telemetry-asserting unit tests in `test_unselected_and_telemetry.rs` and `test_call_dispatch.rs` directly onto `telemetry_capture::capture::arm`, and update `Covers:` headers in `packages/kdf-port/src/call/` to match `CR-05@v2`, `CR-11@v2`, and the 3 `@v2` branch tags.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/kdf-port/src/call`.
- **Unaffected sibling folders & downstream consumers:** Sibling folders (`declaration`, `error`, `port`, `acceptance`) and downstream consumers (`concrete-kdf-kmac256`, `concrete-kdf-blake3-keyed`, `concrete-kem-c12-mp-cat5`, `concrete-kem-bb1-bls12-381-arkworks`, `plan-orchestrator`) have zero public or `test-support` type, signature, or runtime telemetry changes.
- **Coupled revision set:** None (add no `Coupled:` line).
