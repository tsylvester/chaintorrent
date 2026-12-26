# Add `telemetry-capture/capture` Verification to `adapter-idempotency-store-redb/{settings,declaration}` and Remove Telemetry `duration_millis` and Add Cross-Reference in `adapter-idempotency-store-redb/adapter`

- **Kind:** `correction`
- **Status:** `released` (validated by `validate-discovery` run `e9475366`; held until Step 2 planning-document pass lands)
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-idempotency-store-redb/src/settings`, `packages/adapter-idempotency-store-redb/src/declaration`, `packages/adapter-idempotency-store-redb/src/adapter`
- **Held paths:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-idempotency-store-redb/src/settings`, `packages/adapter-idempotency-store-redb/src/declaration`, `packages/adapter-idempotency-store-redb/src/adapter`
- **Raised from:** `packages/adapter-idempotency-store-redb` (Story 1 `US-DEV-SELF-HOST` Ring 3a adapter `telemetry-capture` audit, restated against `57c498ab`, `efbf2b01`, and `validate-discovery` run `9f37f8f4`: `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/process-and-custody-adapters.md`)

## Rules Basis (`57c498ab` and `efbf2b01`)

- Adapters report what built code does: every port operation and every call into the application runs in a span with a structured outcome event (carrying disposition and refusal detail as identifiers and form descriptors), and every elapsed deadline, retry, reached bound, or lapsed lease emits a structured event naming the setting that governed it.
- The collector timestamps each span and event; a duration is calculated by whoever reads them. **No adapter code measures, stores, or reports a duration**; operational `clock-port` use (leases, deadlines, timestamps) is preserved.
- `tracing` is used inside adapter packages and `telemetry-capture`. Tests assert adapter instrumentation exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`).

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-adapters.md` (`### Import: telemetry-capture`, line 22, and Components table row line 65) declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-idempotency-store-redb/adapter`, while omitting it on `adapter-idempotency-store-redb/settings` (line 62) and `adapter-idempotency-store-redb/declaration` (line 63). All 4 folders of `packages/adapter-idempotency-store-redb` are **built** on disk (`error` emits zero `tracing`), `Cargo.toml` already declares `telemetry-capture` in `[dev-dependencies]` with zero unused crate dependencies, and zero local `tracing::Subscriber` exists anywhere in the package.
- **Defects verified in `packages/adapter-idempotency-store-redb`:**
  1. **`packages/adapter-idempotency-store-redb/src/settings` (built):** Emits 4 setting-named `tracing::warn!` bound-reached events with zero `#![cfg_attr(test, ...)]` cross-reference, zero `telemetry_capture::capture::arm` assertions, and missing `telemetry-capture` (`test-support`) in `docs/planning/dependency-map/process-and-custody-adapters.md` lines 22 and 62.
  2. **`packages/adapter-idempotency-store-redb/src/declaration` (built):** Emits 23 `tracing::warn!` bound-mismatch and widening-refusal events with zero `#![cfg_attr(test, ...)]` cross-reference, zero `telemetry_capture::capture::arm` assertions, and missing `telemetry-capture` (`test-support`) in `docs/planning/dependency-map/process-and-custody-adapters.md` lines 22 and 63.
  3. **`packages/adapter-idempotency-store-redb/src/adapter` (built):** Already asserts spans, outcome events, and setting-named events via `telemetry_capture::capture::arm`, but has two defects:
     - `src/adapter/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` (plain backticks at line 28 only).
     - Violates the zero-duration rule by specifying, measuring, and emitting telemetry `duration_millis` on every `IIdempotencyStorePort::invoke` exit:
       - `packages/adapter-idempotency-store-redb/src/adapter/mod.rs:27` specifies an exit outcome event ``carrying `clock-port`-measured `duration_millis` ``.
       - `packages/adapter-idempotency-store-redb/src/adapter/adapter_impl.rs:258, 274, 287, 303, 319, 334` pass `0_u64` as `duration_millis` to `emit_outcome_event` on early-return exits.
       - `packages/adapter-idempotency-store-redb/src/adapter/adapter_impl.rs:420-424` calls `sample_monotonic_clock(self, call_key)` on exit (`end_monotonic`, lines 420–422), computes `let duration_millis = end_monotonic.saturating_sub(started_monotonic);` (line 423), and passes `duration_millis` to `emit_outcome_event(operation_kind, table_kind, duration_millis, &result)` (line 424). (Entry `started_monotonic` at `adapter_impl.rs:308` and `check_call_deadline` at `inner_ports.rs:551-572` remain strictly for operational `call_deadline_millis` enforcement.)
       - `packages/adapter-idempotency-store-redb/src/adapter/inner_ports.rs:410-461` (`emit_outcome_event`) documents `` `clock-port`-measured `duration_millis` `` (line 410), accepts `duration_millis: u64` (line 414), and emits `duration_millis = duration_millis` in `tracing::info!` (line 420) and `tracing::warn!` (line 447).
       - `packages/adapter-idempotency-store-redb/src/adapter/test*.rs` contains zero `duration_millis` assertions (only `lease_duration_millis` and `retention_duration_millis` setting-name assertions exist); `Covers:` headers in `test.rs`, `test_contracts.rs`, `test_invoke_failures.rs`, `test_live.rs`, `test_purge.rs`, `test_saga_and_maintenance.rs`, and `test_stage_lifecycle.rs` reference `XA-03`, `CR-07`, and the affected `invoke` branch tags.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/process-and-custody-adapters.md`:**
  1. Under `### Import: telemetry-capture` (line 22), expand `adapter-idempotency-store-redb/adapter` to `adapter-idempotency-store-redb/{settings,declaration,adapter}`.
  2. In the `Components` table rows for `adapter-idempotency-store-redb/settings` (line 62) and `adapter-idempotency-store-redb/declaration` (line 63), append `, [telemetry-capture](#import-telemetry-capture) (`test-support`)` to `Depends on`.
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-idempotency-store-redb/Cargo.toml`, `fuzz/Cargo.toml`, and `src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folders (`settings`, `declaration`, `adapter`)

Apply after the `docs/planning/dependency-map/process-and-custody-adapters.md` edit lands:

1. **`packages/adapter-idempotency-store-redb/src/settings/mod.rs`:**
   - Directly after lines 1–4, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under the `tracing` instrumentation bullet (line 49), specify adapter spans/events only (**zero durations or timers**), verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_idempotency_store_redb::settings"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up.
   - Version `Requirements:` tag `XA-03@v2`.
   - Version all 5 telemetry-emitting branches to `@v2`: `BRANCH-SETTINGS-TRY-NEW-CALL-DEADLINE-OUT-OF-BOUNDS@v2`, `BRANCH-SETTINGS-TRY-NEW-SCAN-BATCH-OUT-OF-BOUNDS@v2`, `BRANCH-ADMIT-OBJECT-KEY-COUNT-EXCEEDS-MAXIMUM@v2`, `BRANCH-ADMIT-ARRAY-LENGTH-EXCEEDS-MAXIMUM@v2`, `BRANCH-ADMIT-OPERATIONAL-BOUND-REFUSED@v2`.

2. **`packages/adapter-idempotency-store-redb/src/declaration/mod.rs`:**
   - Directly after line 3, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under the `tracing` instrumentation bullet (line 73), specify adapter spans/events only (**zero durations or timers**), verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_idempotency_store_redb::declaration"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up.
   - Version `Requirements:` tags `XA-03@v2`, `CR-07@v2`.
   - Version all 6 telemetry-emitting branches to `@v2`: `BRANCH-INNER-CLOCK-VERIFY-REFUSED@v2`, `BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED@v2`, `BRANCH-INNER-AT-REST-VERIFY-REFUSED@v2`, `BRANCH-NARROW-FOR-HOLDER-NAMESPACE-MISMATCH@v2`, `BRANCH-NARROW-FOR-HOLDER-CAPABILITY-WIDENING-REFUSED@v2`, `BRANCH-NARROW-FOR-HOLDER-BOUNDS-OR-DEADLINE-WIDENING-REFUSED@v2`.

3. **`packages/adapter-idempotency-store-redb/src/adapter/mod.rs`:**
   - Directly after line 4, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Update the `tracing` instrumentation bullet at line 27 to remove `` `clock-port`-measured `duration_millis` `` from the exit outcome event specification, requiring adapter spans and secret-free outcome/setting events only (**zero durations or timers**; operational `clock-port` use is preserved solely for leases, retention, and `call_deadline_millis` enforcement).
   - Version `Requirements:` tags to `XA-03@v2` and `CR-07@v2`.
   - Version all 15 `IIdempotencyStorePort::invoke` branches (every branch exiting through `invoke_inner` / `emit_outcome_event`) to `@v2`:
     - `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-DECODE-REFUSED@v2`
     - `BRANCH-INVOKE-DEADLINE-OR-FENCING-OVERFLOW@v2`
     - `BRANCH-INVOKE-CLOCK-OR-DEADLINE-FAILURE@v2`
     - `BRANCH-INVOKE-FILESYSTEM-OR-REDB-STORAGE-FAILURE@v2`
     - `BRANCH-INVOKE-AT-REST-CIPHER-FAILURE@v2`
     - `BRANCH-ACQUIRE-FRESH-OR-LAPSED-ZERO-CUSTODY-GRANTED@v2`
     - `BRANCH-ACQUIRE-SETTLED-REPLAY-OR-REPLAYED-FAILURE@v2`
     - `BRANCH-ACQUIRE-CONFLICT-MISMATCH-OR-LAPSED-CUSTODY@v2`
     - `BRANCH-RESUME-RECLAIMED-SETTLED-OR-REFUSED@v2`
     - `BRANCH-RENEW-LEASE-GRANTED-OR-REFUSED@v2`
     - `BRANCH-SETTLE-OUTPUT-PRODUCTS-OR-OBSERVED-SETTLEMENT@v2`
     - `BRANCH-CLAIM-SINGLE-USE-OUTPUTS-GRANTED-OR-REFUSED@v2`
     - `BRANCH-CHECKPOINT-SAGA-RUN-TRANSITIONS@v2`
     - `BRANCH-LIST-LAPSED-RECORDS-PAGINATED@v2`
     - `BRANCH-PURGE-EXPIRED-RECORDS-SETTLED-ONLY@v2`

4. **Follow-on `revise` obligations (`settings`, `declaration`, and `adapter`):**
   - `settings/` and `declaration/`: add `telemetry_capture::capture::arm` assertions in `settings/` (all 4 `warn!` events across 5 `@v2` branches) and `declaration/` (bound-mismatch and widening-refusal `warn!` events across all 6 `@v2` branches), and update out-of-date `Covers:` headers.
   - `adapter/adapter_impl.rs`: remove the exit `sample_monotonic_clock(self, call_key)` call and `duration_millis` computation at lines `420–424` (retaining `started_monotonic` at line 308 strictly for operational `call_deadline_millis` enforcement via `check_call_deadline`), and remove the `0_u64` / `duration_millis` arguments from all `emit_outcome_event` calls at lines `258, 274, 287, 303, 319, 334, 424`.
   - `adapter/inner_ports.rs`: update `emit_outcome_event` (`lines 410–461`) to remove the `duration_millis` doc reference (line 410), the `duration_millis: u64` parameter (line 414), and the `duration_millis = duration_millis` structured fields on both `tracing::info!` (line 420) and `tracing::warn!` (line 447).
   - `adapter/test*.rs`: verify zero `duration_millis` assertions exist (none are currently present on disk; add negative assertions on captured `adapter_idempotency_store_redb_outcome` events confirming `duration_millis` is absent), and update `Covers:` headers across `test.rs`, `test_contracts.rs`, `test_invoke_failures.rs`, `test_live.rs`, `test_purge.rs`, `test_saga_and_maintenance.rs`, and `test_stage_lifecycle.rs` to `XA-03@v2`, `CR-07@v2`, and the 15 `@v2` `invoke` branch tags.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/adapter-idempotency-store-redb/src/settings`, `packages/adapter-idempotency-store-redb/src/declaration`, `packages/adapter-idempotency-store-redb/src/adapter`.
- **Sibling folder entering post-commit cross-reference `validate` (zero edits):** `packages/adapter-idempotency-store-redb/src/error` (built; cross-references `[`crate::declaration`]`).
- **Downstream workspace folders:** Zero downstream workspace packages on disk depend on or cross-reference `adapter-idempotency-store-redb`.
- **Coupled revision set:** None (zero local `tracing::Subscriber`; add no `Coupled:` line).
