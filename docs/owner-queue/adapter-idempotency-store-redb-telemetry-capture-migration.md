# Add `telemetry-capture/capture` Verification to `adapter-idempotency-store-redb/{settings,declaration}` and Cross-Reference to `adapter-idempotency-store-redb/adapter`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-idempotency-store-redb/src/settings`, `packages/adapter-idempotency-store-redb/src/declaration`, `packages/adapter-idempotency-store-redb/src/adapter`
- **Held paths:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-idempotency-store-redb/src/settings`, `packages/adapter-idempotency-store-redb/src/declaration`, `packages/adapter-idempotency-store-redb/src/adapter`
- **Raised from:** `packages/adapter-idempotency-store-redb` (Story 1 `US-DEV-SELF-HOST` Ring 3a adapter `telemetry-capture` audit, restated against `57c498ab` and `efbf2b01`: `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/process-and-custody-adapters.md`)

## Rules Basis (`57c498ab` and `efbf2b01`)

- Adapters report what built code does: every port operation and every call into the application runs in a span with a structured outcome event (carrying disposition and refusal detail as identifiers and form descriptors), and every elapsed deadline, retry, reached bound, or lapsed lease emits a structured event naming the setting that governed it.
- The collector timestamps each span and event; a duration is calculated by whoever reads them. **No adapter code measures, stores, or reports a duration**; operational `clock-port` use (leases, deadlines, timestamps) is preserved using the split `clock-port` contract (direct read with no deadline, separate future-returning wait with deadline).
- `tracing` is used inside adapter packages and `telemetry-capture`. Tests assert adapter instrumentation exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`).

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-adapters.md` (`### Import: telemetry-capture`, line 22, and Components table row line 65) declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-idempotency-store-redb/adapter`, while omitting it on `adapter-idempotency-store-redb/settings` (line 62) and `adapter-idempotency-store-redb/declaration` (line 63). All 4 folders of `packages/adapter-idempotency-store-redb` are **built** on disk (`error` emits zero `tracing`), `Cargo.toml` already declares `telemetry-capture` in `[dev-dependencies]` with zero unused crate dependencies, and zero local `tracing::Subscriber` exists anywhere in the package.
- **Defects verified in `packages/adapter-idempotency-store-redb`:**
  1. **`packages/adapter-idempotency-store-redb/src/settings` (built):** Emits 4 setting-named `tracing::warn!` bound-reached events with zero `#![cfg_attr(test, ...)]` cross-reference, zero `telemetry_capture::capture::arm` assertions, and missing `telemetry-capture` (`test-support`) in `docs/planning/dependency-map/process-and-custody-adapters.md` lines 22 and 62.
  2. **`packages/adapter-idempotency-store-redb/src/declaration` (built):** Emits 23 `tracing::warn!` bound-mismatch and widening-refusal events with zero `#![cfg_attr(test, ...)]` cross-reference, zero `telemetry_capture::capture::arm` assertions, and missing `telemetry-capture` (`test-support`) in `docs/planning/dependency-map/process-and-custody-adapters.md` lines 22 and 63.
  3. **`packages/adapter-idempotency-store-redb/src/adapter` (built):** Already asserts spans, outcome events, and setting-named events via `telemetry_capture::capture::arm`, but `src/adapter/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` (plain backticks at line 28 only).

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/process-and-custody-adapters.md` (apply in Step 2):**
  1. Under `### Import: telemetry-capture` (line 22), expand `adapter-idempotency-store-redb/adapter` to `adapter-idempotency-store-redb/{settings,declaration,adapter}`.
  2. In the `Components` table rows for `adapter-idempotency-store-redb/settings` (line 62) and `adapter-idempotency-store-redb/declaration` (line 63), append `, [telemetry-capture](#import-telemetry-capture) (`test-support`)` to `Depends on`.
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-idempotency-store-redb/Cargo.toml`, `fuzz/Cargo.toml`, and `src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folders (`settings`, `declaration`, `adapter`)

Apply after Step 2 lands (together with the Step 3 `clock-port` split update where `declaration`/`error`/`adapter` call `clock-port`):

1. **`packages/adapter-idempotency-store-redb/src/settings/mod.rs`:**
   - Directly after lines 1–4, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under the `tracing` instrumentation bullet (line 49), specify adapter spans/events only (**zero durations or timers**), verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_idempotency_store_redb::settings"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up.
   - Version `Requirements:` tag `XA-03@v2` (or next `@vN` after Step 2).
   - Version all 5 telemetry-emitting branches to `@v2`: `BRANCH-SETTINGS-TRY-NEW-CALL-DEADLINE-OUT-OF-BOUNDS@v2`, `BRANCH-SETTINGS-TRY-NEW-SCAN-BATCH-OUT-OF-BOUNDS@v2`, `BRANCH-ADMIT-OBJECT-KEY-COUNT-EXCEEDS-MAXIMUM@v2`, `BRANCH-ADMIT-ARRAY-LENGTH-EXCEEDS-MAXIMUM@v2`, `BRANCH-ADMIT-OPERATIONAL-BOUND-REFUSED@v2`.

2. **`packages/adapter-idempotency-store-redb/src/declaration/mod.rs`:**
   - Directly after line 3, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under the `tracing` instrumentation bullet (line 73), specify adapter spans/events only (**zero durations or timers**), verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_idempotency_store_redb::declaration"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up.
   - Version `Requirements:` tags `XA-03@v2`, `CR-07@v2` (or next `@vN` after Step 2).
   - Version all 6 telemetry-emitting branches to `@v2`: `BRANCH-INNER-CLOCK-VERIFY-REFUSED@v2`, `BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED@v2`, `BRANCH-INNER-AT-REST-VERIFY-REFUSED@v2`, `BRANCH-NARROW-FOR-HOLDER-NAMESPACE-MISMATCH@v2`, `BRANCH-NARROW-FOR-HOLDER-CAPABILITY-WIDENING-REFUSED@v2`, `BRANCH-NARROW-FOR-HOLDER-BOUNDS-OR-DEADLINE-WIDENING-REFUSED@v2`.

3. **`packages/adapter-idempotency-store-redb/src/adapter/mod.rs`:**
   - Directly after line 4, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Ensure zero telemetry duration/timer obligations remain (preserving operational `clock-port` use only, under Step 3's split clock contract).

4. **Follow-on `revise` obligations (`settings`, `declaration`, and `adapter` for split `clock-port` if applicable):**
   - Add `telemetry_capture::capture::arm` assertions in `settings/` (all 4 `warn!` events across 5 `@v2` branches) and `declaration/` (bound-mismatch and widening-refusal `warn!` events across all 6 `@v2` branches), and update out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/adapter-idempotency-store-redb/src/settings`, `packages/adapter-idempotency-store-redb/src/declaration`, `packages/adapter-idempotency-store-redb/src/adapter`.
- **Sibling folder entering post-commit cross-reference `validate` (zero edits):** `packages/adapter-idempotency-store-redb/src/error` (built; cross-references `[`crate::declaration`]`).
- **Downstream workspace folders:** Zero downstream workspace packages on disk depend on or cross-reference `adapter-idempotency-store-redb`.
- **Coupled revision set:** None (zero local `tracing::Subscriber`; add no `Coupled:` line).
