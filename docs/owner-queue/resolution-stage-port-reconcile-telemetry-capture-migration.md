# Proposed Correction: Migrate `resolution-stage-port/reconcile` Tests to `telemetry-capture/capture`

- **Kind:** proposed correction
- **Blocks:** `packages/resolution-stage-port/src/reconcile`
- **Status:** `released`
- **Resolution:** pending `validate-discovery`

## Source

Proposed planning update from `correction` run `101b9279-3f5f-42d4-9d4d-a643d968d573` on `packages/resolution-stage-port/src/reconcile` under owner-released `workspace-telemetry-capture-package.md` and `docs/agents/standards/testing/tests/telemetry-capture.md` (quoted verbatim):

> ## Proposed Planning Update: Migrate `resolution-stage-port/reconcile` Tests to `telemetry-capture/capture`
>
> ### 1. Discovery Finding (Verified on Disk)
>
> - **Built folder:** `packages/resolution-stage-port/src/reconcile` (manifest: `packages/resolution-stage-port/Cargo.toml`).
> - **Defect on disk:**
>   - `packages/resolution-stage-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]` (declaring only `boundary-wrappers`, `idempotency-store-port`, and `protocol-products`).
>   - `packages/resolution-stage-port/src/reconcile/test_telemetry.rs` defines two local `tracing::Subscriber` implementations (`ThreadRoutingSubscriber` and `CaptureSubscriber`), installs `ThreadRoutingSubscriber::new()` via `tracing::subscriber::set_global_default` behind `std::sync::Once` (discarding `Err` and falling back to `tracing::subscriber::set_default`), invokes `tracing::callsite::rebuild_interest_cache()`, returns `Interest::always()` and `Some(LevelFilter::TRACE)` instead of `Interest::sometimes()` and `None`, omits caller target filtering and bounded record limits, and wraps capture in a local `TelemetryCapture` / `RecordedTelemetry` harness.
>   - `packages/resolution-stage-port/src/reconcile/mod.rs` declares `#[cfg(test)] mod test_telemetry;` and omits both the `#[cfg(test)]` cross-reference to `telemetry_capture::capture` and the requirement that test telemetry assertions use `telemetry_capture::capture::arm` exclusively.
>   - `packages/resolution-stage-port/src/reconcile/interface.rs` defines `#[cfg(test)] pub(super) type TestTelemetryEventMap` and `#[cfg(test)] pub(super) type SharedTestTelemetry` referencing `super::test_telemetry::RecordedTelemetry`.
>   - Four unit-test files import `super::test_telemetry::TelemetryCapture` and call `TelemetryCapture::install()` across 7 tests:
>     - `packages/resolution-stage-port/src/reconcile/test_pre_dispatch.rs` (3 tests: `pre_dispatch_refuses_unselected_member_without_touching_store_or_port`, `pre_dispatch_refuses_out_of_bounds_scan_batch_limit_and_emits_setting_event`, `pre_dispatch_refuses_oversized_or_incompatible_single_key_custody_slots`);
>     - `packages/resolution-stage-port/src/reconcile/test_scan_and_resume.rs` (2 tests: `list_lapsed_empty_returns_empty_report_and_records_duration`, `scanned_record_with_incompatible_or_oversized_custody_slots_escalates_without_aborting_batch`);
>     - `packages/resolution-stage-port/src/reconcile/test_settlement_and_outcomes.rs` (1 test: `reclaimed_grant_batch_and_prefetch_settle_output_products_and_replay_idempotently`);
>     - `packages/resolution-stage-port/src/reconcile/test_batch_and_escalation.rs` (1 test: `multi_record_batch_defers_escalates_saturates_and_preserves_earlier_released_custody`).
>
> ### 2. Planning-Document and Research-Area Edits Required
>
> - **`docs/planning`:** None required. `docs/planning/dependency-map/resolution-install-and-publish-stage-ports.md`, `docs/planning/milestones/host-cas-custody-settlement-and-application-stage-family-ports.md`, and `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md` already declare `telemetry-capture` (`dev-dependencies` / `test-support` only) on `resolution-stage-port/reconcile`.
> - **`docs/research`:** None required.
>
> ### 3. Package Build-Manifest and Package-Root Updates Required
>
> - **`packages/resolution-stage-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `protocol-products`): `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }`. Leave `[dependencies]` and `[features]` unchanged.
> - **`packages/resolution-stage-port/src/lib.rs`:** No change required.
>
> ### 4. Module-Documentation Updates for Built Folder `packages/resolution-stage-port/src/reconcile`
>
> 1. **Cross-reference (`#[cfg_attr(test, ...)]`):** Immediately after the existing `idempotency_store_port::port_substitute` `#![cfg_attr(any(test, feature = "test-support"), ...)]` attribute in `packages/resolution-stage-port/src/reconcile/mod.rs`, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
> 2. **Instrumentation specification:** Append to the existing Instrumentation bullet in `packages/resolution-stage-port/src/reconcile/mod.rs` that `#[cfg(test)]` unit tests capture and assert all required `tracing` spans, outcome events, and setting-named events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`), arming with caller target filter `"resolution_stage_port::reconcile"` and a bounded `max_records` limit, with zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, and zero local capture-harness wrapper (`XA-03@v2`).
> 3. **Versioned `Requirements:` tags:** Update `XA-03` → `XA-03@v2` (retaining `PR-10`, `PR-11`, `LC-12` unversioned).
> 4. **Versioned branch contract tags (`@v2`):** Bump the 9 branch tags whose `#[cfg(test)]` tests assert instrumentation via `TelemetryCapture::install()`:
>    - `BRANCH-RECONCILE-UNSELECTED-MEMBER@v2`
>    - `BRANCH-RECONCILE-SCAN-BATCH-LIMIT-OUT-OF-BOUNDS@v2`
>    - `BRANCH-RECONCILE-SINGLE-KEY-CUSTODY-SLOTS-INVALID@v2`
>    - `BRANCH-RECONCILE-LIST-LAPSED-EMPTY@v2`
>    - `BRANCH-RECONCILE-RECORD-SCANNED-CUSTODY-SLOT-INCOMPATIBLE@v2`
>    - `BRANCH-RECONCILE-RECORD-PORT-SETTLED-OUTPUT@v2`
>    - `BRANCH-RECONCILE-RECORD-PORT-DEFERRED-FOR-RETRY@v2`
>    - `BRANCH-RECONCILE-RECORD-PORT-UNRESOLVABLE-FOR-ESCALATION@v2`
>    - `BRANCH-RECONCILE-PASS-COMPLETE@v2`
>    Leave all remaining 16 branch tags unversioned.
> 5. **Follow-on implementation obligations for `revise`:** Delete `test_telemetry.rs`; remove `#[cfg(test)] mod test_telemetry;` from `mod.rs` and `TestTelemetryEventMap` / `SharedTestTelemetry` from `interface.rs`; replace `TelemetryCapture::install()` across `test_pre_dispatch.rs`, `test_scan_and_resume.rs`, `test_settlement_and_outcomes.rs`, and `test_batch_and_escalation.rs` with `telemetry_capture::capture::arm`; and update `Covers:` tags to `XA-03@v2` and the 9 `@v2` branch tags.
>
> ### 5. Reach and Coupled Revision Set
>
> - Sole affected built folder: `packages/resolution-stage-port/src/reconcile`. Sibling folders (`declaration`, `error`, `port`, `acceptance`, `call`) and downstream plan-only `packages/plan-orchestrator/src/completer` are unaffected.
> - **Coupled revision set:** **No** (zero cross-folder signature or type changes; add no `Coupled:` line).
