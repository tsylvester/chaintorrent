# Migrate `submission-port/{acceptance,call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/settlement-and-claim-ports.md`, `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md`, `packages/submission-port/Cargo.toml`, `packages/submission-port/src/acceptance`, `packages/submission-port/src/call`, `packages/submission-port/src/reconcile`, `packages/submission-port/src/port_substitute`
- **Held paths:** `docs/planning/dependency-map/settlement-and-claim-ports.md`, `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md`, `packages/submission-port/Cargo.toml`, `packages/submission-port/src/acceptance`, `packages/submission-port/src/call`, `packages/submission-port/src/reconcile`, `packages/submission-port/src/port_substitute`
- **Raised from:** `packages/submission-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/settlement-and-claim-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/settlement-and-claim-ports.md` (`### Import: telemetry-capture`, heading line 19, `Consumed by` bullet line 21, and `Components` rows at lines 44–46) already declares `telemetry-capture` (`test-support`) on `submission-port/call`, `submission-port/reconcile`, and `submission-port/port_substitute`, and omits `submission-port/acceptance` from lines 21 and 43 even though `packages/submission-port/src/acceptance/checks.rs` emits two setting-named `tracing::warn!` bound-exceeded events (`setting = "max_sponsor_units"` and `setting = "max_call_payload_bytes"`). Likewise, `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md` line 18 (`**Shared telemetry-capture test-support dependency**`) currently lists ``(`*-port/call`, irreversible `*-port/reconcile`, process-boundary `*-port/port_substitute`, and `package-host-port/acceptance`)`` and omits `submission-port/acceptance`. All 7 folders of `packages/submission-port` are **built** on disk (`declaration`, `error`, and `port` emit zero `tracing`), and `packages/submission-port/Cargo.toml` has **zero** unused crate dependencies.
- **Defects verified across `packages/submission-port`:**
  1. `packages/submission-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `docs/planning/dependency-map/settlement-and-claim-ports.md` lines 21 and 43 omit `submission-port/acceptance`, and `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md` line 18 currently lists ``(`*-port/call`, irreversible `*-port/reconcile`, process-boundary `*-port/port_substitute`, and `package-host-port/acceptance`)``, omitting `submission-port/acceptance`.
  3. **`packages/submission-port/src/acceptance` (built):** `src/acceptance/checks.rs:166,253` emit two setting-named `tracing::warn!` events (`setting = "max_sponsor_units"` on `BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED` and `setting = "max_call_payload_bytes"` on `BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED`) with **zero** `telemetry_capture::capture::arm` assertions, and `acceptance/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  4. **`packages/submission-port/src/call` (built):** `src/call/test_telemetry.rs` defines local `IdleInterestSubscriber` and `CapturingTracingSubscriber`, holds `TELEMETRY_CAPTURE_LOCK` (`packages/submission-port/src/call/test_telemetry.rs:211,218`), calls `set_global_default(IdleInterestSubscriber)`, `with_default`, and `rebuild_interest_cache()`, wraps capture in `with_captured_telemetry`, omits telemetry assertions on 3 of the 6 `call_submission` branches, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  5. **`packages/submission-port/src/reconcile` (built):** `src/reconcile/test_tracing_harness.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, holds `TELEMETRY_LOCK`, calls `set_global_default(IdleInterestSubscriber)` with a warm-up call, wraps capture in `with_captured_telemetry` (covering only 3 of 15 branches), and `reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  6. **`packages/submission-port/src/port_substitute` (built):** `src/port_substitute/test_fixtures.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, holds `TELEMETRY_LOCK`, calls `set_global_default(IdleInterestSubscriber)` and `with_default`, wraps capture in `with_captured_telemetry` (covering only 4 of 9 branches), and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  - Because `call`, `reconcile`, and `port_substitute` all call `set_global_default(IdleInterestSubscriber)` in the shared `submission-port` unit-test binary and `acceptance` sits upstream of all three and arms `telemetry_capture::capture::arm`, `{acceptance, call, reconcile, port_substitute}` **form a coupled revision set** (`//! Coupled:`).

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/settlement-and-claim-ports.md`:**
  - Under `### Import: telemetry-capture` (heading line 19; bullet line 21), update ``- **Consumed by (`dev-dependencies` / `test-support` only):**`` to `` `{payment,submission,publisher-proof,claim-verifier}-port/{call,port_substitute}`, `{payment,submission}-port/reconcile`, `submission-port/acceptance` ``.
  - In the `Components` table row for `submission-port/acceptance` (line 43), append ``, [telemetry-capture](#import-telemetry-capture) (`test-support`)`` to `Depends on`.
- **`docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md`:**
  - On line 18 (under `**Shared telemetry-capture test-support dependency**`), update the parenthetical enumeration from ``(`*-port/call`, irreversible `*-port/reconcile`, process-boundary `*-port/port_substitute`, and `package-host-port/acceptance`)`` to include `submission-port/acceptance` alongside `package-host-port/acceptance` (``(`*-port/call`, irreversible `*-port/reconcile`, process-boundary `*-port/port_substitute`, `package-host-port/acceptance`, and `submission-port/acceptance`)``) so it matches `docs/planning/dependency-map/settlement-and-claim-ports.md`.
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/submission-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `protocol-products = { path = "../protocol-products", features = ["test-support"] }`; leave `[dependencies]`, `[features]`, `packages/submission-port/fuzz/Cargo.toml`, and `packages/submission-port/src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`acceptance`, `call`, `reconcile`, `port_substitute`)

1. **`packages/submission-port/src/acceptance/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call`, `crate::reconcile`, `crate::port_substitute` `` (removed on coupled `revise`).
   - Document `#[cfg(test)]` verification of the setting-named bound-exceeded `tracing::warn!` events (`setting = "max_sponsor_units"` and `setting = "max_call_payload_bytes"`) exclusively via `telemetry_capture::capture::arm` (target `"submission_port::acceptance"`, bounded `max_records`, zero local subscriber or harness).
   - Version affected `Requirements:` tags `IC-05@v2`, `LC-13@v2`, `LC07@v2`, `RO-01@v2`, `RO-02@v2`.
   - Version the **2** telemetry-emitting branches in `admit_submission_composition` (`src/acceptance/mod.rs:62-70`) to `@v2`: `BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED@v2`, `BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED@v2`.

2. **`packages/submission-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::acceptance`, `crate::reconcile`, `crate::port_substitute` `` (removed on coupled `revise`).
   - Document `#[cfg(test)]` verification of `"submission_port.call"` spans, dispatch `INFO` events, and outcome events exclusively via `telemetry_capture::capture::arm` (target `"submission_port::call"`, bounded `max_records`, zero local subscriber, lock, or harness).
   - Version `Requirements:` tags `LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`.
   - Version all **6** `call_submission` branches (`src/call/mod.rs:59-83`) to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-FRESH-DISALLOWED-FOR-OPERATION@v2`, `BRANCH-CALL-FRESH-SLOT-FORM-MISMATCH@v2`, `BRANCH-CALL-RESUME-HEADER-MISMATCH@v2`, `BRANCH-CALL-DISPATCH-FRESH@v2`, `BRANCH-CALL-DISPATCH-RESUME-BY-KEY@v2`.

3. **`packages/submission-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` alongside the existing `#![cfg_attr(any(test, feature = "test-support"), ...)]` inner attribute cross-reference (`src/reconcile/mod.rs:165-169`).
   - Add ``//! Coupled: `crate::acceptance`, `crate::call`, `crate::port_substitute` `` (removed on coupled `revise`).
   - Under `reconcile_submission_lapsed_lease` direct workspace `tracing` instrumentation bullets, specify `#[cfg(test)]` verification of `"submission_reconcile"` spans, outcome events, and setting-named events (`"store_plan_params.timing_policy.lease_duration_millis"`, `"submission_plan_params.deadline_millis"`, `"store_plan_params.timing_policy.retention_duration_millis"`) exclusively via `telemetry_capture::capture::arm` (target `"submission_port::reconcile"`, bounded `max_records`, zero local subscriber, lock, or warm-up call).
   - Version `Requirements:` tags `XA-03@v2`, `LC-13@v2`, `LC07@v2`, `X33@v2`.
   - Version all **15** `reconcile_submission_lapsed_lease` branches (`src/reconcile/mod.rs:97-158`) to `@v2`: `BRANCH-RECONCILE-PRECHECK-OPERATION-OR-TIMING-REFUSED@v2`, `BRANCH-RECONCILE-MEMBER-OR-VERSION-REFUSED@v2`, `BRANCH-RECONCILE-TLS-DEDUP-OR-SPONSOR-INPUT-REFUSED@v2`, `BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2`, `BRANCH-RECONCILE-STORE-ALREADY-SETTLED-RECEIPT@v2`, `BRANCH-RECONCILE-STORE-ALREADY-SETTLED-OBSERVED-REFUSAL@v2`, `BRANCH-RECONCILE-STORE-RESUME-ERROR-OR-UNEXPECTED-OUTPUT@v2`, `BRANCH-RECONCILE-RECLAIMED-CUSTODY-OR-DEDUP-INVALID@v2`, `BRANCH-RECONCILE-QUERY-PORT-ERROR@v2`, `BRANCH-RECONCILE-QUERY-RECEIPT-SETTLED@v2`, `BRANCH-RECONCILE-QUERY-PENDING@v2`, `BRANCH-RECONCILE-QUERY-OBSERVED-REFUSAL-SETTLED@v2`, `BRANCH-RECONCILE-ABSENT-SETTLE-NO-EFFECT@v2`, `BRANCH-RECONCILE-ABSENT-RERUN-SETTLED-OR-PENDING@v2`, `BRANCH-RECONCILE-ABSENT-RERUN-ERROR-OR-UNEXPECTED-ABSENT@v2`.

4. **`packages/submission-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::acceptance`, `crate::call`, `crate::reconcile` `` (removed on coupled `revise`).
   - Under `Direct workspace tracing instrumentation`, specify `#[cfg(test)]` verification of `"submission_substitute_invoke"` spans, outcome events, and setting-named `"submission_substitute_setting_triggered"` events (`"submission_plan_params.deadline_millis"`, `"submission_plan_params.max_call_payload_bytes"`, `"submission_plan_params.max_sponsor_units"`, `"declaration.max_sponsor_units"`) exclusively via `telemetry_capture::capture::arm` (target `"submission_port::port_substitute"`, bounded `max_records`, zero local subscriber or lock).
   - Version `Requirements:` tags `LC-13@v2`, `LC07@v2`, `RO-01@v2`, `RO-02@v2`, `XA-03@v2`, `XA-11@v2`, `X33@v2`.
   - Version all **9** `ISubmissionPort::invoke` branches (`src/port_substitute/mod.rs:153-190`) to `@v2`: `BRANCH-INVOKE-OUTER-PRE-EFFECT-STATE@v2`, `BRANCH-INVOKE-FRESH-DISALLOWED-FOR-OPERATION@v2`, `BRANCH-INVOKE-RECEIPT-TLS-OR-COMPOSITION-REFUSED@v2`, `BRANCH-INVOKE-NONCE-REPLAY-OR-STALE-REFUSED@v2`, `BRANCH-INVOKE-SPONSORSHIP-BUDGET-OR-QUOTA-EXHAUSTED@v2`, `BRANCH-INVOKE-POST-EFFECT-REVERT-OR-AMBIGUOUS-BROADCAST@v2`, `BRANCH-INVOKE-SUBMIT-HEALTHY@v2`, `BRANCH-INVOKE-PROVISIONAL-HOOK@v2`, `BRANCH-INVOKE-QUERY-RECEIPT@v2`.

5. **Follow-on coupled `revise` obligations (`{acceptance, call, reconcile, port_substitute}` together):**
   - Delete `src/reconcile/test_tracing_harness.rs` (and `#[path = "test_tracing_harness.rs"] mod tracing_harness;` from `src/reconcile/test.rs`); remove all local subscriber/lock/capture machinery from `src/call/test_telemetry.rs` and `src/port_substitute/test_fixtures.rs`.
   - Add `telemetry_capture::capture::arm` assertions in `acceptance` (both setting-named `WARN` events), `call` (all 6 `@v2` branches), `reconcile` (all 15 `@v2` branches + 3 setting-named events), and `port_substitute` (all 9 `@v2` branches + 4 setting-named events), update out-of-date `Covers:` headers across unit tests and doctests in all four folders, and remove the mutual `Coupled:` lines from all four `mod.rs` files.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/submission-port/src/acceptance`, `packages/submission-port/src/call`, `packages/submission-port/src/reconcile`, `packages/submission-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `submission_port::{acceptance,call,reconcile,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** **None.**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold` (`submission_port::acceptance`, `mod.rs:110`), `packages/plan-orchestrator/src/saga_runner` (`submission_port::acceptance`, `mod.rs:244`; `submission_port::call`, `mod.rs:245`), and `packages/plan-orchestrator/src/completer` (`submission_port::acceptance`, `mod.rs:108`; `submission_port::reconcile`, `mod.rs:109`; `submission_port::port_substitute`, `mod.rs:124`).
- **Unaffected sibling and downstream folders on disk (zero references to `submission_port::{acceptance,call,reconcile,port_substitute}`):**
  - **Built:** `packages/submission-port/src/{declaration,error,port}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
- **Coupled revision set:** **Yes — `{packages/submission-port/src/acceptance, packages/submission-port/src/call, packages/submission-port/src/reconcile, packages/submission-port/src/port_substitute}`** (mutual backticked ``//! Coupled: `` lines across all four `mod.rs` files so all three local `set_global_default(IdleInterestSubscriber)` installations in the shared `submission-port` unit-test binary are removed atomically).
