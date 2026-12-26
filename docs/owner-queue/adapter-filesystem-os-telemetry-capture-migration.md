# Add `telemetry-capture/capture` Verification to `adapter-filesystem-os/{settings,declaration}` and Cross-Reference to `adapter-filesystem-os/adapter`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-filesystem-os/src/settings`, `packages/adapter-filesystem-os/src/declaration`, `packages/adapter-filesystem-os/src/adapter`
- **Held paths:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-filesystem-os/src/settings`, `packages/adapter-filesystem-os/src/declaration`, `packages/adapter-filesystem-os/src/adapter`
- **Raised from:** `packages/adapter-filesystem-os` (Story 1 `US-DEV-SELF-HOST` Ring 3a adapter `telemetry-capture` audit, restated against `57c498ab` and `efbf2b01`: `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/process-and-custody-adapters.md`)

## Rules Basis (`57c498ab` and `efbf2b01`)

- Adapters report what built code does: every port operation and every call into the application runs in a span with a structured outcome event (carrying disposition and refusal detail as identifiers and form descriptors), and every elapsed deadline, retry, reached bound, or lapsed lease emits a structured event naming the setting that governed it.
- The collector timestamps each span and event; a duration is calculated by whoever reads them. **No adapter code measures, stores, or reports a duration** (no `Instant::now()`, `.elapsed()`, or duration fields in telemetry).
- `tracing` is used inside adapter packages and `telemetry-capture`. Tests assert adapter instrumentation exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`).

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-adapters.md` (`### Import: telemetry-capture`, line 22, and Components table row line 61) declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-filesystem-os/adapter`, while omitting it on `adapter-filesystem-os/settings` (line 58) and `adapter-filesystem-os/declaration` (line 59) even though both built folders actively emit `tracing` spans and structured events. All 4 folders of `packages/adapter-filesystem-os` are **built** on disk (`error` emits zero `tracing`). `packages/adapter-filesystem-os/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` in `[dev-dependencies]` and has zero unused crate dependencies. Zero local `tracing::Subscriber` exists anywhere in `packages/adapter-filesystem-os`.
- **Defects verified in `packages/adapter-filesystem-os`:**
  1. **`packages/adapter-filesystem-os/src/settings` (built):** Wraps `admit_os_filesystem_settings` in `tracing::info_span!("admit_os_filesystem_settings", ...)` and emits `tracing::debug!` / `tracing::warn!` with zero `#![cfg_attr(test, ...)]` cross-reference, zero `telemetry_capture::capture::arm` assertions, and missing `telemetry-capture` (`test-support`) in `docs/planning/dependency-map/process-and-custody-adapters.md` lines 22 and 58.
  2. **`packages/adapter-filesystem-os/src/declaration` (built):** Wraps `declare_os_filesystem` in `tracing::info_span!("declare_os_filesystem", ...)` and emits `tracing::debug!` / `tracing::warn!` with zero `#![cfg_attr(test, ...)]` cross-reference, zero `telemetry_capture::capture::arm` assertions, and missing `telemetry-capture` (`test-support`) in `docs/planning/dependency-map/process-and-custody-adapters.md` lines 22 and 59.
  3. **`packages/adapter-filesystem-os/src/adapter` (built):** Already asserts spans, outcome events, and setting-named events via `telemetry_capture::capture::arm`, but `src/adapter/mod.rs` line 25 references `telemetry_capture::capture` only in plain backticks instead of `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
  4. Any telemetry timer, `Instant`/`.elapsed()` measurement, or duration field in `packages/adapter-filesystem-os/src/adapter` violates `57c498ab`/`efbf2b01` and must be removed.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/process-and-custody-adapters.md` (apply in Step 2):**
  1. Under `### Import: telemetry-capture` (line 22), expand `adapter-filesystem-os/adapter` to `adapter-filesystem-os/{settings,declaration,adapter}`.
  2. In the `Components` table rows for `adapter-filesystem-os/settings` (line 58) and `adapter-filesystem-os/declaration` (line 59), append `, [telemetry-capture](#import-telemetry-capture) (`test-support`)` to `Depends on`.
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-filesystem-os/Cargo.toml`, `fuzz/Cargo.toml`, and `src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folders (`settings`, `declaration`, `adapter`)

Apply after Step 2 lands:

1. **`packages/adapter-filesystem-os/src/settings/mod.rs`:**
   - Directly beneath `//! - [`filesystem_port::declaration`]` (line 6), add `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Document `admit_os_filesystem_settings`'s adapter `tracing` instrumentation (spans and events only, **zero durations or timers**) verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_filesystem_os::settings"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up.
   - Version `Requirements:` tags `SI-05@v2`, `PR-04@v2` (or next `@vN` after Step 2).
   - Version all 10 `admit_os_filesystem_settings` branches to `@v2`: `BRANCH-ADMIT-DOCUMENT-NOT-OBJECT@v2`, `BRANCH-ADMIT-UNKNOWN-OR-OVERSIZED-FIELD@v2`, `BRANCH-ADMIT-SCHEMA-VERSION-INVALID@v2`, `BRANCH-ADMIT-HOLDER-SCOPE-INVALID@v2`, `BRANCH-ADMIT-ROOT-DIRECTORY-MISSING-OR-WRONG-KIND@v2`, `BRANCH-ADMIT-ROOT-DIRECTORY-PATH-INVALID@v2`, `BRANCH-ADMIT-CALL-DEADLINE-INVALID@v2`, `BRANCH-ADMIT-MAX-IO-BYTES-INVALID@v2`, `BRANCH-ADMIT-SUCCESS-WITH-DEFAULTS@v2`, `BRANCH-ADMIT-SUCCESS-EXPLICIT@v2`.

2. **`packages/adapter-filesystem-os/src/declaration/mod.rs`:**
   - Directly beneath `//! - [`filesystem_port::declaration`]` (line 12), add `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Document `declare_os_filesystem`'s adapter `tracing` instrumentation (spans and events only, **zero durations or timers**) verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_filesystem_os::declaration"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up.
   - Version `Requirements:` tags `SI-05@v2`, `PR-04@v2` (or next `@vN` after Step 2).
   - Version all 9 `declare_os_filesystem` branches to `@v2`: `BRANCH-DECLARE-PLAINTEXT-CAS-SCOPE@v2`, `BRANCH-DECLARE-CIPHERTEXT-STORE-SCOPE@v2`, `BRANCH-DECLARE-CONFIGURATION-STORE-SCOPE@v2`, `BRANCH-DECLARE-CUSTODY-KEYRING-SCOPE-FULL-CEILING@v2`, `BRANCH-DECLARE-CUSTODY-KEYRING-SCOPE-LOW-CEILING@v2`, `BRANCH-DECLARE-JOB-AND-IDEMPOTENCY-SCOPE-FULL-CEILING@v2`, `BRANCH-DECLARE-JOB-AND-IDEMPOTENCY-SCOPE-LOW-CEILING@v2`, `BRANCH-DECLARE-PACKAGE-MANAGER-CONFIG-SCOPE@v2`, `BRANCH-DECLARE-STRICT-AUXILIARY-STORE-SCOPES@v2`.

3. **`packages/adapter-filesystem-os/src/adapter/mod.rs`:**
   - Replace line 25 (`//! - `telemetry_capture::capture` ...`) with `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Remove any duration/timer obligation (`Instant`/`.elapsed()`) from `adapter` module documentation and implementation/tests (keep spans and outcome/setting-named events verified via `telemetry_capture::capture::arm`).

4. **Follow-on `revise` obligations (`settings`, `declaration`, and `adapter` where timers/durations are removed):**
   - Add `telemetry_capture::capture::arm` assertions in `settings/` (all 10 `@v2` branches) and `declaration/` (all 9 `@v2` branches), remove any `Instant`/`.elapsed()` telemetry timer or duration field in `adapter/`, and update out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/adapter-filesystem-os/src/settings`, `packages/adapter-filesystem-os/src/declaration`, `packages/adapter-filesystem-os/src/adapter`.
- **Sibling folder entering post-commit cross-reference `validate` (zero edits):** `packages/adapter-filesystem-os/src/error` (built; cross-references `[`crate::declaration`]`).
- **Downstream workspace folders:** Zero downstream workspace packages on disk depend on or cross-reference `adapter-filesystem-os`.
- **Coupled revision set:** None (zero local `tracing::Subscriber`; add no `Coupled:` line).
