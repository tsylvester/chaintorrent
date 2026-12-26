# Migrate `adapter-entropy-os/adapter` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released` (validated by `validate-discovery` run `216b9891`; held until Step 2 planning-document pass lands)
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/adapter-entropy-os/src/adapter`
- **Held paths:** `packages/adapter-entropy-os/src/adapter`
- **Raised from:** `packages/adapter-entropy-os` (Story 1 `US-DEV-SELF-HOST` Ring 3a adapter `telemetry-capture` audit, restated against `57c498ab` and `efbf2b01`: `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/testing/tests/telemetry-capture.md`, and `docs/planning/dependency-map/cryptographic-and-process-concretes.md`)

## Rules Basis (`57c498ab` and `efbf2b01`)

- Adapters report what built code does: every port operation and every call into the application runs in a span with a structured outcome event (carrying disposition and refusal detail as identifiers and form descriptors), and every elapsed deadline, retry, reached bound, or lapsed lease emits a structured event naming the setting that governed it.
- The collector timestamps each span and event; a duration is calculated by whoever reads them. **No adapter code measures, stores, or reports a duration** (no `Instant::now()`, `.elapsed()`, or duration fields in telemetry).
- `tracing` is used inside adapter packages and `telemetry-capture`. Tests assert adapter instrumentation exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`).

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md` (`### Import: telemetry-capture`, line 26, and Components table row for `adapter-entropy-os/adapter`, line 65) already declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-entropy-os/adapter`. All 4 folders of `packages/adapter-entropy-os` are **built** on disk (`settings`, `declaration`, and `error` emit zero `tracing`), and `packages/adapter-entropy-os/Cargo.toml` and `fuzz/Cargo.toml` have zero unused crate dependencies.
- **Defects verified in `packages/adapter-entropy-os`:**
  1. `packages/adapter-entropy-os/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `packages/adapter-entropy-os/src/adapter/test_invoke.rs` (lines 39–276) defines local telemetry subscriber and capture-harness infrastructure (`TelemetryFieldVisitor`, `RecordedSpan`, `RecordedEvent`, `AdapterTelemetrySubscriber`, `THREAD_ACTIVE_SUBSCRIBER`, `PERSISTENT_TELEMETRY_DISPATCH: OnceLock<Dispatch>`, `ThreadTelemetryCaptureGuard`, `ThreadScopedTelemetrySubscriber` implementing `tracing::Subscriber`, `AdapterTelemetrySubscriber::with_captured_telemetry`, and `ensure_persistent_telemetry_dispatch` calling `tracing::dispatcher::set_global_default`), consumed across `src/adapter/test_invoke.rs`, `src/adapter/test_invoke_draw.rs`, and `src/adapter/test_contracts.rs` (which imports `super::test_invoke::ensure_persistent_telemetry_dispatch` at line 34 and calls it at lines 44, 110, 182, and 249).
  3. `packages/adapter-entropy-os/src/adapter/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` and the `telemetry_capture::capture::arm` verification specification.
  4. Active `Instant`/`.elapsed()`/`duration_micros` telemetry measurements and assertions violate `57c498ab`/`efbf2b01` across four files in `packages/adapter-entropy-os/src/adapter`:
     - `src/adapter/mod.rs`: module documentation specifies `duration_micros: u64` and `std::time::Instant` rationale (lines 13–14) and `duration_micros` in all four `invoke` branch descriptions (`BRANCH-INVOKE-RECEIPT-FORM-REFUSAL` header line 118 / `Decision:` line 120, `BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT` header line 123 / `Decision:` line 125, `BRANCH-INVOKE-CSPRNG-FAILURE` header line 128 / `Decision:` line 130, `BRANCH-INVOKE-DRAW-SUCCESS` header line 133 / `Decision:` line 135).
     - `src/adapter/invoke.rs`: imports `std::time::Instant` (line 7), defines `elapsed_duration_micros(started_at: Instant) -> u64` (lines 261–263), accepts and emits `duration_micros` in `emit_handle_scope_bound_reached_event` (lines 266, 282), `emit_receipt_form_refusal_event` (lines 288, 297), `emit_member_error_warn_event` (lines 309, 318), and `emit_draw_ok_event` (lines 329, 336), and calls `Instant::now()` / `elapsed_duration_micros(started_at)` and forwards `duration_micros` in `evaluate_invoke` (lines 365, 383, 389, 395, 406, 409, 416).
     - `src/adapter/test_invoke.rs`: asserts `event.fields.u64_fields.contains_key("duration_micros")` (lines 415, 526).
     - `src/adapter/test_invoke_draw.rs`: documents `duration_micros` in test contracts/assertions (lines 41, 111, 220) and asserts `event.fields.u64_fields.contains_key("duration_micros")` (line 192).

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required by this item. `docs/planning/dependency-map/cryptographic-and-process-concretes.md` (`### Import: telemetry-capture`, line 26, and Components table row for `adapter-entropy-os/adapter`, line 65) already declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-entropy-os/adapter`, and the governing instrumentation and telemetry-capture standards are already in force under `57c498ab`/`efbf2b01` (`docs/agents/standards/code/instrumentation/required-instrumentation.md` and `docs/agents/standards/testing/tests/telemetry-capture.md`).

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-entropy-os/Cargo.toml`:** Add strictly under `[dev-dependencies]` (alphabetically after `proptest.workspace = true`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/adapter-entropy-os/src/adapter`

Apply to `packages/adapter-entropy-os/src/adapter/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** At the end of the opening overview block, directly after line 20 and before the blank `//!` line preceding `//! Requirements:`, add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **Instrumentation specification (no durations):** Under `<OsEntropyAdapter as IEntropyPort>::invoke` `OS_ENTROPY_INVOKE_SPAN_NAME` (lines 13–14), remove the `duration_micros: u64` field specification and the `std::time::Instant` rationale sentence, and specify `#[cfg(test)]` verification of `"entropy_port.os.invoke"` spans, secret-free `Ok`/`Err` outcome events, and setting-named `"handle_scope.allowed_draw_bounds"` bound-violation events — **with zero duration fields, zero `Instant`/`.elapsed()` telemetry timers, and zero operational clock reads** — exclusively via `telemetry_capture::capture::arm` against `"adapter_entropy_os::adapter"` with bounded `max_records` and zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or serialization locks (`CR-05@v2`).
3. **Versioned `Requirements:` tag:** Bump `CR-05` -> `CR-05@v2`.
4. **Versioned branch contract tags (`<OsEntropyAdapter as IEntropyPort>::invoke`):** Bump all 4 telemetry-emitting `invoke` branches to `@v2` and remove `duration_micros` from each branch's `Decision:` text (lines 120, 125, 130, 135; headers at lines 118, 123, 128, 133): `BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2`, `BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT@v2`, `BRANCH-INVOKE-CSPRNG-FAILURE@v2`, `BRANCH-INVOKE-DRAW-SUCCESS@v2`.
5. **Follow-on `revise` obligations:**
   - Delete all local subscriber/capture items (`TelemetryFieldVisitor`, `RecordedSpan`, `RecordedEvent`, `AdapterTelemetrySubscriber`, `THREAD_ACTIVE_SUBSCRIBER`, `PERSISTENT_TELEMETRY_DISPATCH`, `ThreadTelemetryCaptureGuard`, `ThreadScopedTelemetrySubscriber`, and `ensure_persistent_telemetry_dispatch`) from `src/adapter/test_invoke.rs` (lines 39–276), and remove the `super::test_invoke::ensure_persistent_telemetry_dispatch` import (line 34) and calls (lines 44, 110, 182, 249) from `src/adapter/test_contracts.rs`.
   - Remove all active `Instant`/`.elapsed()`/`duration_micros` telemetry measurements and assertions from `src/adapter/invoke.rs` (lines 7, 261–263, 266/282, 288/297, 309/318, 329/336, 365, 383, 389, 395, 406, 409, 416), `src/adapter/test_invoke.rs` (lines 415, 526), and `src/adapter/test_invoke_draw.rs` (lines 41, 111, 192, 220).
   - Rewrite `src/adapter/test_invoke.rs` and `src/adapter/test_invoke_draw.rs` directly onto `telemetry_capture::capture::arm`, and update out-of-date `Covers:` headers in `src/adapter/` unit tests (including `test_invoke.rs`, `test_invoke_draw.rs`, and `test_contracts.rs`) and doctests to reference `CR-05@v2` and the four `@v2` invoke branch tags.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/adapter-entropy-os/src/adapter`.
- **Unaffected sibling & downstream folders:** Built sibling folders `packages/adapter-entropy-os/src/{settings,declaration,error}` emit zero `tracing` and do not reference `crate::adapter`. Zero downstream workspace packages on disk depend on or cross-reference `adapter-entropy-os`.
- **Coupled revision set:** None (add no `Coupled:` line).
