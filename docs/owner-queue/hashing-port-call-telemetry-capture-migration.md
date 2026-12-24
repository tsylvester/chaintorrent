# Migrate `hashing-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/hashing-port/src/call`
- **Held paths:** `packages/hashing-port/src/call`
- **Raised from:** `packages/hashing-port/src/call` (scheduled `telemetry-capture` migration on built Ring 2a ports per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/cryptographic-delivery-families.md`)

## Discovery Finding (Verified on Disk)

- **Built folder:** `packages/hashing-port/src/call` (`packages/hashing-port/Cargo.toml`, `packages/hashing-port/src/lib.rs`). Sibling built folders `declaration`, `error`, `port`, and `acceptance` contain zero `tracing` calls, zero `tracing::Subscriber` implementations, and zero telemetry capture harnesses.
- **Defects verified on disk:**
  1. `packages/hashing-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`, contrary to `docs/planning/dependency-map/cryptographic-delivery-families.md` (`hashing-port/call` depends on `[telemetry-capture](#import-telemetry-capture) (test-support)`), `docs/planning/technical-requirements.md`, `docs/planning/tech-stack.md`, `docs/agents/standards/structure/boundaries/placement.md`, and `docs/agents/standards/testing/tests/telemetry-capture.md`.
  2. `packages/hashing-port/src/call/test_telemetry_harness.rs` defines two local `tracing::Subscriber` implementations (`IdleInterestSubscriber` and `CallTelemetrySubscriber`), installs a global default via `tracing::dispatcher::set_global_default` behind `OnceLock` (silently discarding `Err`), uses `tracing::subscriber::with_default` and `tracing::callsite::rebuild_interest_cache()` inside a local package test, returns `Some(LevelFilter::TRACE)` from `max_level_hint`, omits caller target filtering and a bounded `max_records` overflow limit, runs a 512-attempt warm-up/retry loop calling `std::thread::yield_now()` and `std::thread::sleep(Duration::from_millis(1))`, and wraps capture in a local `CallTelemetrySubscriber` harness.
  3. `packages/hashing-port/src/call/mod.rs` declares `#[cfg(test)] mod test_telemetry_harness;`, omits the `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`, and omits the specification that `#[cfg(test)]` instrumentation assertions capture spans and outcome events exclusively through `telemetry_capture::capture::arm`.
  4. Six unit tests in `packages/hashing-port/src/call/test_call_telemetry.rs` (3 tests) and `packages/hashing-port/src/call/test_call_telemetry_outcomes.rs` (3 tests) capture via `CallTelemetrySubscriber`.
- **Production instrumentation verified intact:** `packages/hashing-port/src/call/telemetry.rs` emits `tracing::info_span!("hashing_port.call", ...)` and `tracing::info!` / `tracing::warn!` under `module_path!()` target `"hashing_port::call::telemetry"`, matching `ArmCaptureParams` prefix filter `"hashing_port::call"`. No production code change in `telemetry.rs` or `call_hashing` is required.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required (`docs/planning/dependency-map/cryptographic-delivery-families.md`, `dependency-map.md`, `technical-requirements.md`, `tech-stack.md`, and `milestones.md` already specify `telemetry-capture` in `dev-dependencies` / `test-support` only and prohibit local subscribers/harnesses).

## Package Build-Manifest and Package-Root Updates Required

- **`packages/hashing-port/Cargo.toml`:** Under `[dev-dependencies]`, add alphabetically after `subtle.workspace = true`:
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```
  Leave `[dependencies]`, `[features]`, `packages/hashing-port/fuzz/Cargo.toml`, and `packages/hashing-port/src/lib.rs` unchanged.

## Module-Documentation Updates for Built Folder `packages/hashing-port/src/call`

Apply to `packages/hashing-port/src/call/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Immediately after the opening `//!` summary block (before `//! Requirements:`), add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **Direct instrumentation test-capture specification:** Append to the `Direct workspace tracing span and secret-free outcome instrumentation` bullet under `call_hashing` that `#[cfg(test)]` unit tests capture and assert all required `"hashing_port.call"` spans and structured `tracing::info!` / `tracing::warn!` outcome events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`), arming with caller target filter `targets: vec!["hashing_port::call".to_owned()]` and bounded `max_records: 8_usize`, disarming via `CaptureGuard::finish` before any subsequent `arm` on the same thread, asserting directly on `CapturedTelemetry` (`spans` and `events`), and holding zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, zero local capture-harness wrapper, and zero retries, warm-up calls, yields, sleeps, or locks (`CR-02@v3`, `CR-11@v2`).
3. **Versioned `Requirements:` tags:** Bump `CR-02@v2` -> `CR-02@v3` and `CR-11` -> `CR-11@v2` (do not add `RO-04`, `RO-05`, or `XA-07`, which belong to `telemetry-capture/capture`).
4. **Versioned branch contract tags (`@v2`):** Bump the 6 `Branches (call_hashing)` tags to `@v2`, noting in each `Outcome:` that instrumentation is verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`:
   - `BRANCH-CALL-UNSELECTED-MEMBER` -> `BRANCH-CALL-UNSELECTED-MEMBER@v2`
   - `BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSAL` -> `BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSAL@v2`
   - `BRANCH-CALL-RESUME-BY-KEY-PORT-REFUSAL-OR-FAIL-CLOSED` -> `BRANCH-CALL-RESUME-BY-KEY-PORT-REFUSAL-OR-FAIL-CLOSED@v2`
   - `BRANCH-CALL-MEMBER-ERROR-SURFACED` -> `BRANCH-CALL-MEMBER-ERROR-SURFACED@v2`
   - `BRANCH-CALL-OUTPUT-FORM-MISMATCH-REFUSAL` -> `BRANCH-CALL-OUTPUT-FORM-MISMATCH-REFUSAL@v2`
   - `BRANCH-CALL-DISPATCH-SUCCESS` -> `BRANCH-CALL-DISPATCH-SUCCESS@v2`
   Keep all 10 non-`call_hashing` branch tags unchanged.
5. **Follow-on implementation obligations for `revise`:**
   - Delete `packages/hashing-port/src/call/test_telemetry_harness.rs` and remove `#[cfg(test)] mod test_telemetry_harness;` from `packages/hashing-port/src/call/mod.rs`.
   - Migrate all 6 tests in `test_call_telemetry.rs` and `test_call_telemetry_outcomes.rs` directly onto `telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, arm}` (`targets: vec!["hashing_port::call".to_owned()], max_records: 8`), calling `guard.finish()` immediately after each `call_hashing` invocation before arming any subsequent guard on the same thread, and asserting directly on `CapturedTelemetry`.
   - Update `Covers:` headers inside `packages/hashing-port/src/call/` to match `CR-02@v3`, `CR-11@v2`, and the 6 `BRANCH-CALL-*@v2` tags.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/hashing-port/src/call`.
- **Unaffected sibling folders & downstream consumers:** All 4 sibling folders in `packages/hashing-port` (`declaration`, `error`, `port`, `acceptance`), `test-support` builders/contract runners, fuzz targets, and all downstream packages referencing `hashing-port` have zero public/`test-support` type, signature, or runtime emission changes.
- **Coupled revision set:** None (add no `Coupled:` line).
