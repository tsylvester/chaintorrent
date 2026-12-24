# Migrate `ingest-port/call` Tests to `telemetry-capture/capture` and Remove Stale `ingest-port/port_substitute` Edge

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/ingest-port/src/call`, `docs/planning/dependency-map/cas-package-and-ingest-ports.md`
- **Held paths:** `packages/ingest-port/src/call`, `docs/planning/dependency-map/cas-package-and-ingest-ports.md`
- **Raised from:** `packages/ingest-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/cas-package-and-ingest-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/cas-package-and-ingest-ports.md` declares `telemetry-capture` (`test-support`) on `ingest-port/call`, and also lists a stale `telemetry-capture` (`test-support`) edge on `ingest-port/port_substitute` even though `packages/ingest-port/src/port_substitute` emits **zero** `tracing` spans/events and performs zero telemetry assertions (`call_ingest` telemetry is verified in `ingest-port/call`). All 6 folders of `packages/ingest-port` are **built** on disk (`declaration`, `error`, `port`, `acceptance`, and `port_substitute` emit zero `tracing`), and `packages/ingest-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/ingest-port`:**
  1. `packages/ingest-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `packages/ingest-port/src/call/test_telemetry_harness.rs` defines a local `RecordingSubscriber`, calls `set_global_default` / `set_default` / `rebuild_interest_cache()`, runs a 256-iteration `MAX_CALLSITE_WARMUP_ATTEMPTS` retry loop calling `std::thread::yield_now()`, wraps capture in `with_captured_call_telemetry`, omits telemetry assertions on 3 of the 7 `call_ingest` branches (`BRANCH-CALL-DISALLOWED-IDEMPOTENCY-SCOPE`, `BRANCH-CALL-INPUT-RECEIPT-FORM-REFUSAL`, `BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSAL`), and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. `docs/planning/dependency-map/cas-package-and-ingest-ports.md` lines 21 and 51 carry a stale `telemetry-capture` (`test-support`) edge on `ingest-port/port_substitute`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/cas-package-and-ingest-ports.md`:**
  - Under `### Import: telemetry-capture` (heading line 19; bullet line 21), update ``- **Consumed by (`dev-dependencies` / `test-support` only):**`` to `` `{cas,package-host}-port/{call,port_substitute}`, `cas-port/reconcile`, `package-host-port/acceptance`, `ingest-port/call` `` (removing `ingest-port/port_substitute`).
  - In the `Components` table row for `ingest-port/port_substitute` (line 51), remove ``, [telemetry-capture](#import-telemetry-capture) (`test-support`)``.
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/ingest-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `protocol-products = { path = "../protocol-products", features = ["test-support"] }`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`packages/ingest-port/src/call/mod.rs`)

1. Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
2. Under `call_ingest` direct `tracing` telemetry rationale, specify `#[cfg(test)]` verification of all `"ingest_family_call"` spans, completion/refusal events, and setting-named bound/retry events (`"tarball_ceiling"`, `"deadline_millis"`, `"retry_budget"`) exclusively via `telemetry_capture::capture::arm` (target `"ingest_port::call"`, bounded `max_records`, zero local subscriber, zero warm-up loop or `yield_now`).
3. Version `Requirements:` tags `FF-01@v2`, `PC-02@v2`, `LC08@v2`, `S30@v2`.
4. Version all 7 instrumented `call_ingest` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-DISALLOWED-IDEMPOTENCY-SCOPE@v2`, `BRANCH-CALL-PLAN-OR-DECLARATION-POLICY-REFUSAL@v2`, `BRANCH-CALL-INPUT-RECEIPT-FORM-REFUSAL@v2`, `BRANCH-CALL-MEMBER-ERROR-PROPAGATED-INTACT@v2`, `BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSAL@v2`, `BRANCH-CALL-DISPATCH-AND-OUTPUT-VERIFIED-SUCCESS@v2`.
5. **Follow-on `revise` obligations on `packages/ingest-port/src/call`:** Delete `src/call/test_telemetry_harness.rs` (relocating `poll_send_future` and `assert_send_sync_static` into `src/call/test_harness.rs` with zero local subscriber or warm-up loop), remove `mod test_telemetry_harness;` from `call/mod.rs`, update the `poll_send_future` / `assert_send_sync_static` imports in `test.rs`, `test_producer_contract.rs`, `test_consumer_contract.rs`, `test_call_dispatch.rs`, and `test_call_refusals.rs` to import from `super::test_harness`, migrate `test_call_dispatch.rs` and `test_call_refusals.rs` onto `telemetry_capture::capture::arm` covering all 7 `@v2` branches, and update out-of-date `Covers:` headers across `call/` unit tests and doctests.

## Reach and Coupled Revision Set

- **Affected built folder:** `packages/ingest-port/src/call`.
- **Existing downstream folders on disk cross-referencing `ingest_port::call` (or `crate::call` inside `ingest-port`) (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** `packages/ingest-port/src/port_substitute` (already conforms to the updated `cas-package-and-ingest-ports.md` row with zero `telemetry-capture` references).
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner`.
- **Unaffected sibling folders:** `packages/ingest-port/src/{declaration,error,port,acceptance,port_substitute}`.
- **Coupled revision set:** None (single affected folder; add no `Coupled:` line).
