# Migrate `cas-port/{call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/cas-port/src/call`, `packages/cas-port/src/reconcile`, `packages/cas-port/src/port_substitute`
- **Held paths:** `packages/cas-port/src/call`, `packages/cas-port/src/reconcile`, `packages/cas-port/src/port_substitute`
- **Raised from:** `packages/cas-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/cas-package-and-ingest-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/cas-package-and-ingest-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `cas-port/call`, `cas-port/reconcile`, and `cas-port/port_substitute` (`PR-04`, `PR-05`, `PR-06`, `XA-03`; `RO-04`, `RO-05`, `XA-07` belong to `telemetry-capture` per `docs/planning/technical-requirements.md` line 64). All 7 folders of `packages/cas-port` are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing` and require zero edits), and `packages/cas-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/cas-port`:**
  1. `packages/cas-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/cas-port/src/call` (built):** `src/call/test_telemetry.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, discards `Err` from `set_global_default`, and uses `with_default` inside `capture_call_telemetry` (called by `test_dispatch.rs`, `test_dispatch_resume.rs`, `test_refusals.rs`), and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/cas-port/src/reconcile` (built):** Emits `"cas_reconcile"` span, outcome events, and setting-named events (`engine.rs`, `telemetry.rs`) with zero `#[cfg(test)]` `telemetry_capture::capture::arm` assertions, and `reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  4. **`packages/cas-port/src/port_substitute` (built):** `src/port_substitute/test.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, discards `Err` from `set_global_default`, and uses `with_default` inside `invoke_with_telemetry` (called by `test_invoke_outer_and_intake.rs`, `test_invoke_commit_integrity.rs`, `test_invoke_quota_and_pins.rs`, `test_invoke_fencing_and_faults.rs`), and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  - Because both `call/test_telemetry.rs` and `port_substitute/test.rs` call `set_global_default(IdleInterestSubscriber)` in the shared `cas-port` unit-test binary (and `port_substitute` depends on `reconcile`, which depends on `call`), `{packages/cas-port/src/call, packages/cas-port/src/reconcile, packages/cas-port/src/port_substitute}` must revise together as a coupled revision set so zero `IdleInterestSubscriber` remains compiled when `telemetry_capture::capture::arm` runs under `cargo test -p cas-port`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/cas-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `packages/cas-port/src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`, `port_substitute`)

1. **`packages/cas-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `Direct poll-scoped instrumentation rationale`, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` with zero local subscriber or harness.
   - Version `Requirements:` tags `PR-04` -> `PR-04@v2`, `PR-05` -> `PR-05@v2`, `PR-06` -> `PR-06@v2`.
   - Add ``//! Coupled: `crate::reconcile`, `crate::port_substitute` `` (backticked inline code so default-feature `cargo doc --no-deps --document-private-items` stays clean while `port_substitute` is `#[cfg(any(test, feature = "test-support"))]`).
   - Version the 7 `call_cas` branches to `@v2` (`BRANCH-CALL-UNSELECTED-MEMBER@v2`, `BRANCH-CALL-INVALID-EXECUTION-CONTEXT@v2`, `BRANCH-CALL-READ-ONLY-RESUME-REFUSED@v2`, `BRANCH-CALL-FRESH-PRE-DECODE-REFUSED@v2`, `BRANCH-CALL-ACCEPTANCE-REFUSED@v2`, `BRANCH-CALL-FRESH-DISPATCH@v2`, `BRANCH-CALL-RESUME-BY-KEY-DISPATCH@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

2. **`packages/cas-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `Primary four-slot reconciliation entrypoint and direct workspace tracing instrumentation`, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags `XA-03` -> `XA-03@v2`, `PR-04` -> `PR-04@v2`, `PR-05` -> `PR-05@v2`.
   - Add ``//! Coupled: `crate::call`, `crate::port_substitute` ``.
   - Version the 17 `reconcile_cas` branches to `@v2` (`BRANCH-RECONCILE-UNSELECTED-CAS-MEMBER@v2` through `BRANCH-RECONCILE-COMMITTED-SUCCESS@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

3. **`packages/cas-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `Direct workspace tracing instrumentation`, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags `PR-04` -> `PR-04@v2`, `PR-05` -> `PR-05@v2`, `PR-06` -> `PR-06@v2`, `XA-03` -> `XA-03@v2`.
   - Add ``//! Coupled: `crate::call`, `crate::reconcile` ``.
   - Version the 11 `ICasPort::invoke` branches to `@v2` (`BRANCH-INVOKE-OUTER-PRE-CUSTODY-BACKEND-OFFLINE@v2` through `BRANCH-INVOKE-PIN-UNPIN-AND-QUOTA-EVICTION-SETTLEMENT@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

4. **Follow-on coupled `revise` obligations (`{call, reconcile, port_substitute}`):**
   - Delete `src/call/test_telemetry.rs` (and `#[cfg(test)] mod test_telemetry;` from `call/mod.rs`) and remove the local subscriber / `invoke_with_telemetry` harness from `src/port_substitute/test.rs`.
   - Migrate all `call` and `port_substitute` telemetry assertions and add `reconcile` telemetry assertions directly onto `telemetry_capture::capture::arm`, update all out-of-date `Covers:` headers across unit tests and doctests in `call/`, `reconcile/`, and `port_substitute/` to `@v2`, and remove the `Coupled:` lines from all three `mod.rs` files.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/cas-port/src/call`, `packages/cas-port/src/reconcile`, `packages/cas-port/src/port_substitute`.
- **Unaffected sibling & downstream folders:**
  - **Built:** `packages/cas-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec}`, `packages/plan-orchestrator/src/{error,plan_intake}`.
  - **Plan-only / in-flight:** `packages/settings-catalogue/src/catalogue`, `packages/plan-orchestrator/src/{declaration_graph,fold,saga_runner,completer}`.
- **Coupled revision set:** **Yes — `{packages/cas-port/src/call, packages/cas-port/src/reconcile, packages/cas-port/src/port_substitute}`.**
