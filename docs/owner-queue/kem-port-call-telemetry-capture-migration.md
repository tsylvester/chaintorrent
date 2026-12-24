# Migrate `kem-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/kem-port/src/call`
- **Held paths:** `packages/kem-port/src/call`
- **Raised from:** `packages/kem-port/src/call` (scheduled `telemetry-capture` migration on built Ring 2a ports per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/cryptographic-delivery-families.md`)

## Discovery Finding (Verified on Disk)

- **Built folder:** `packages/kem-port/src/call` (`packages/kem-port/Cargo.toml`, `packages/kem-port/src/lib.rs`). Sibling built folders `declaration`, `error`, `port`, and `acceptance` contain zero `tracing` / subscriber usage and zero edge to `call`.
- **Defects verified on disk:**
  1. `packages/kem-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`, contrary to `docs/planning/dependency-map/cryptographic-delivery-families.md` (`kem-port/call` depends on `[telemetry-capture](#import-telemetry-capture) (test-support)`), `docs/agents/standards/structure/boundaries/placement.md`, and `docs/agents/standards/testing/tests/telemetry-capture.md`.
  2. `packages/kem-port/src/call/test_telemetry.rs` defines two local `tracing::Subscriber` types (`IdleInterestSubscriber` and `CallTelemetrySubscriber`), calls `tracing::subscriber::set_global_default`, `tracing::subscriber::with_default`, and `tracing::callsite::rebuild_interest_cache()` inside tests, runs a 64-iteration warm-up retry loop with `std::thread::yield_now()`, and wraps capture in `CallTelemetrySubscriber::capture_ok_call` / `capture_err_call` consumed across `test.rs`, `test_dispatch.rs`, `test_dispatch_capsule_and_suspension.rs`, `test_refusals.rs`, `test_slot_and_member_errors.rs`, and `test_telemetry.rs`.
  3. `packages/kem-port/src/call/mod.rs` omits the `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` and omits the specification binding `#[cfg(test)]` instrumentation assertions exclusively to `telemetry_capture::capture::arm`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/kem-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `packages/kem-port/src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/kem-port/src/call`

Apply to `packages/kem-port/src/call/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Immediately after the opening `//!` summary paragraphs (before `//! Requirements:`), add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **Versioned `Requirements:` tags:** Bump `CD-08` -> `CD-08@v2` and `CR-08` -> `CR-08@v2`. Do not add `RO-04`, `RO-05`, or `XA-07`.
3. **Architectural surface `#[cfg(test)]` telemetry-capture bullet:** Under `Architectural surface and owned types`, add `- In #[cfg(test)] instrumentation verification:` specifying that every `call_kem` boundary-span (`"kem_port.call"`, target prefix `"kem_port::call"`), `.await`-suspension span-release, and structured outcome-event test arms `telemetry_capture::capture::arm` directly on the calling thread with bounded `ArmCaptureParams` (`targets: vec!["kem_port::call".to_owned()]`, bounded `max_records`), drives `call_kem` on that thread, inspects `CaptureGuard::{spans, events, snapshot, finish}`, and asserts directly on `telemetry_capture::capture::{CapturedTelemetry, RecordedSpan, RecordedEvent}` with zero local `tracing::Subscriber` implementation, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture-wrapper harness, and zero retries, warm-up calls, `std::thread::yield_now()` yields, sleeps, or serialization locks.
4. **Versioned `Branches (call_kem)` tags:** Bump all 9 `call_kem` branch tags to `@v2` (updating inline `CD-08`/`CR-08` citations to `CD-08@v2`/`CR-08@v2`) and note in each branch's `Outcome` that its `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`:
   - `BRANCH-CALL-UNSELECTED-IDENTIFIER` -> `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`
   - `BRANCH-CALL-STAGE-OR-GRANT-SCOPE-REFUSAL` -> `BRANCH-CALL-STAGE-OR-GRANT-SCOPE-REFUSAL@v2`
   - `BRANCH-CALL-SLOT-FORM-REFUSAL` -> `BRANCH-CALL-SLOT-FORM-REFUSAL@v2`
   - `BRANCH-CALL-DISPATCH-SETUP` -> `BRANCH-CALL-DISPATCH-SETUP@v2`
   - `BRANCH-CALL-DISPATCH-ISSUE` -> `BRANCH-CALL-DISPATCH-ISSUE@v2`
   - `BRANCH-CALL-DISPATCH-REISSUE` -> `BRANCH-CALL-DISPATCH-REISSUE@v2`
   - `BRANCH-CALL-DISPATCH-ENCAPSULATE` -> `BRANCH-CALL-DISPATCH-ENCAPSULATE@v2`
   - `BRANCH-CALL-DISPATCH-DECAPSULATE` -> `BRANCH-CALL-DISPATCH-DECAPSULATE@v2`
   - `BRANCH-CALL-PROPAGATE-MEMBER-ERROR` -> `BRANCH-CALL-PROPAGATE-MEMBER-ERROR@v2`
   Keep all remaining 14 non-telemetry branch tags unchanged.
5. **Follow-on obligations for `revise`:** Delete `IdleInterestSubscriber`, `CallTelemetrySubscriber`, `ensure_telemetry_dispatch_anchor`, `TelemetryFieldVisitor`, and local capture structs from `test_telemetry.rs`, migrate `test_telemetry.rs`, `test_dispatch.rs`, `test_dispatch_capsule_and_suspension.rs`, `test_refusals.rs`, and `test_slot_and_member_errors.rs` directly onto `telemetry_capture::capture::arm`, and synchronize `Covers:` headers across `packages/kem-port/src/call/` tests and doctests to `CD-08@v2`, `CR-08@v2`, and the 9 `BRANCH-CALL-*@v2` tags.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/kem-port/src/call`.
- **Unaffected sibling folders & downstream consumers:** Sibling folders (`declaration`, `error`, `port`, `acceptance`) and downstream consumers (`concrete-kem-c12-mp-cat5`, `concrete-kem-bb1-bls12-381-arkworks`, `concrete-proof-schnorr-bls12-381-arkworks`, `plan-orchestrator`) have zero public or `test-support` type, signature, or runtime changes.
- **Coupled revision set:** None (add no `Coupled:` line).
