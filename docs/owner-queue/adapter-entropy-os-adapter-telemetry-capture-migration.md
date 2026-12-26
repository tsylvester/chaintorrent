# Migrate `adapter-entropy-os/adapter` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `open`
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
  2. `packages/adapter-entropy-os/src/adapter/test_invoke.rs` (lines 38–276) defines local telemetry subscriber and capture-harness infrastructure (`TelemetryFieldVisitor`, `RecordedSpan`, `RecordedEvent`, `AdapterTelemetrySubscriber`, `THREAD_ACTIVE_SUBSCRIBER`, `PERSISTENT_TELEMETRY_DISPATCH: OnceLock<Dispatch>`, `ThreadTelemetryCaptureGuard`, `ThreadScopedTelemetrySubscriber` implementing `tracing::Subscriber`, `AdapterTelemetrySubscriber::with_captured_telemetry`, and `ensure_persistent_telemetry_dispatch` calling `tracing::dispatcher::set_global_default`), consumed across `src/adapter/test_invoke.rs` and `src/adapter/test_invoke_draw.rs`.
  3. `packages/adapter-entropy-os/src/adapter/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` and the `telemetry_capture::capture::arm` verification specification.
  4. Any telemetry timer, `Instant`/`.elapsed()` measurement, or duration field in `packages/adapter-entropy-os/src/adapter` violates `57c498ab`/`efbf2b01` and must be removed.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** Handled in Step 2 (no separate queue item needed).

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-entropy-os/Cargo.toml`:** Add strictly under `[dev-dependencies]` (alphabetically after `proptest.workspace = true`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/adapter-entropy-os/src/adapter`

Apply to `packages/adapter-entropy-os/src/adapter/mod.rs` (after Step 2 lands):

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Directly after the opening dependency paragraph (lines 1–3), add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **Instrumentation specification (no durations):** Under `<OsEntropyAdapter as IEntropyPort>::invoke` `OS_ENTROPY_INVOKE_SPAN_NAME`, specify `#[cfg(test)]` verification of `"entropy_port.os.invoke"` spans, secret-free `Ok`/`Err` outcome events, and setting-named `"handle_scope.allowed_draw_bounds"` bound-violation events — **with zero duration fields, zero `Instant`/`.elapsed()` telemetry timers, and zero operational clock reads** — exclusively via `telemetry_capture::capture::arm` against `"adapter_entropy_os::adapter"` with bounded `max_records` and zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or serialization locks (`CR-05@v2`).
3. **Versioned `Requirements:` tag:** Bump `CR-05` -> `CR-05@v2` (or next `@vN` after Step 2).
4. **Versioned branch contract tags (`<OsEntropyAdapter as IEntropyPort>::invoke`):** Bump all 4 telemetry-emitting `invoke` branches to `@v2`: `BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2`, `BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT@v2`, `BRANCH-INVOKE-CSPRNG-FAILURE@v2`, `BRANCH-INVOKE-DRAW-SUCCESS@v2`.
5. **Follow-on `revise` obligations:** Delete all local subscriber/capture items from `src/adapter/test_invoke.rs`, remove any `Instant`/`.elapsed()` telemetry timer or duration field from `src/adapter/`, rewrite `src/adapter/test_invoke.rs` and `src/adapter/test_invoke_draw.rs` directly onto `telemetry_capture::capture::arm`, and update out-of-date `Covers:` headers in `src/adapter/` unit tests and doctests.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/adapter-entropy-os/src/adapter`.
- **Unaffected sibling & downstream folders:** Built sibling folders `packages/adapter-entropy-os/src/{settings,declaration,error}` emit zero `tracing` and do not reference `crate::adapter`. Zero downstream workspace packages on disk depend on or cross-reference `adapter-entropy-os`.
- **Coupled revision set:** None (add no `Coupled:` line).
