# Remove Unused `subtle` Dependency and Migrate `seed-host-port/{call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/seed-host-port/src/call`, `packages/seed-host-port/src/reconcile`, `packages/seed-host-port/src/port_substitute`
- **Held paths:** `packages/seed-host-port/src/call`, `packages/seed-host-port/src/reconcile`, `packages/seed-host-port/src/port_substitute`
- **Raised from:** `packages/seed-host-port` (Story 1 `US-DEV-SELF-HOST` `-D unused-crate-dependencies` and `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/ledger-and-swarm-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/ledger-and-swarm-ports.md` (`### Import: telemetry-capture`, heading line 20, `Consumed by` bullet line 22, and `Components` rows at lines 78–80) already declares `telemetry-capture` (`test-support`) on `seed-host-port/call`, `seed-host-port/reconcile`, and `seed-host-port/port_substitute` and declares zero `subtle` dependency on `seed-host-port`. All 7 folders of `packages/seed-host-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`, `port_substitute`) are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing`).
- **Defects verified across `packages/seed-host-port`:**
  1. **Unused `subtle` crate dependency:** `packages/seed-host-port/Cargo.toml` declares `"dep:subtle"` in `[features].test-support` (line 18), `subtle = { workspace = true, optional = true }` in `[dependencies]` (line 26), and `subtle.workspace = true` in `[dev-dependencies]` (line 34), while **zero** files in `packages/seed-host-port/src/` or `packages/seed-host-port/fuzz/` reference `subtle`, failing `-D unused-crate-dependencies`.
  2. **Missing `telemetry-capture` in `[dev-dependencies]`:** `packages/seed-host-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  3. **`packages/seed-host-port/src/call` (built):** `src/call/test_tracing.rs` defines local `CapturingTracingSubscriber` and `ThreadRoutingTracingSubscriber`, calls `set_global_default(ThreadRoutingTracingSubscriber)` and `rebuild_interest_cache()`, wraps capture in `with_captured_tracing`, omits telemetry assertions on `BRANCH-CALL-RESUME-BY-KEY-DISPATCH-SUCCESS`, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  4. **`packages/seed-host-port/src/reconcile` (built):** Wraps all 11 `reconcile_seed_host` branches (`src/reconcile/mod.rs:105-149`) inside `"seed_host_reconcile"` spans emitting outcome events and `"store_plan_params.timing_policy.lease_duration_millis"` setting-named events with **zero** `telemetry_capture::capture::arm` assertions, and `reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`. Because `call` and `reconcile` are independent sibling folders in the shared `seed-host-port` unit-test binary and `call/test_tracing.rs` installs `set_global_default`, `{seed_host_port::call, seed_host_port::reconcile}` form a coupled revision set.
  5. **`packages/seed-host-port/src/port_substitute` (built):** Wraps all 14 `ISeedHostPort::invoke` branches (`src/port_substitute/mod.rs:212-279`) inside `"seed_host_substitute_invoke"` spans emitting outcome events and all 6 setting-named events (`"plan_params.capacity_quota"`, `"declaration.max_object_swarm_locators"`, `"declaration.max_pin_verified_slices"`, `"declaration.max_evicted_roots_per_call"`, `"declaration.max_archive_holding_records"`, `"store_plan_params.timing_policy.lease_duration_millis"`) with **zero** `telemetry_capture::capture::arm` assertions, and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/seed-host-port/Cargo.toml`:**
  1. Remove `"dep:subtle",` from `[features].test-support`, `subtle = { workspace = true, optional = true }` from `[dependencies]`, and `subtle.workspace = true` from `[dev-dependencies]`.
  2. Add `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` strictly under `[dev-dependencies]` (alphabetically after `protocol-products = { path = "../protocol-products", features = ["test-support"] }`).
  - Leave `packages/seed-host-port/src/lib.rs` and `packages/seed-host-port/fuzz/Cargo.toml` unchanged.

## Module-Documentation Updates for Built Folders (`call`, `reconcile`, `port_substitute`)

1. **`packages/seed-host-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by coupled `revise`).
   - Under `Sole family-call entrypoint and direct workspace instrumentation`, specify `#[cfg(test)]` verification of `"call_seed_host"` spans and outcome events exclusively via `telemetry_capture::capture::arm` (target `"seed_host_port::call"`, bounded `max_records`, zero local subscriber, `set_global_default`, or `rebuild_interest_cache`).
   - Version `Requirements:` tag `SW-03@v3`.
   - Version all **4** `call_seed_host` branches (`src/call/mod.rs:57-73`) to `@v2`: `BRANCH-CALL-UNSELECTED-MEMBER-REFUSED@v2`, `BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v2`, `BRANCH-CALL-RESUME-BY-KEY-DISPATCH-SUCCESS@v2`, `BRANCH-CALL-MEMBER-ERROR-SURFACED-UNCHANGED@v2`.

2. **`packages/seed-host-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` alongside the existing `#[cfg_attr(any(test, feature = "test-support"), ...)]` cross-reference.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Under `reconcile_seed_host` `tracing` bullets, specify `#[cfg(test)]` verification of `"seed_host_reconcile"` spans, outcome events, and `"store_plan_params.timing_policy.lease_duration_millis"` setting-named events exclusively via `telemetry_capture::capture::arm` (target `"seed_host_port::reconcile"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `XA-03@v2`, `SW-03@v2`.
   - Version all **11** `reconcile_seed_host` branches (`src/reconcile/mod.rs:105-149`) to `@v2`: `BRANCH-RECONCILE-UNSELECTED-SEED-HOST@v2`, `BRANCH-RECONCILE-READ-ONLY-OPERATION-REFUSED@v2`, `BRANCH-RECONCILE-STAGE-KEY-SCOPE-OR-TIMESTAMP-REFUSED@v2`, `BRANCH-RECONCILE-OUTCOME-OR-TICKET-FORM-VALIDATION-REFUSED@v2`, `BRANCH-RECONCILE-PRE-STORE-ACCEPTANCE-REFUSED@v2`, `BRANCH-RECONCILE-STORE-CALL-ERROR-PROPAGATED@v2`, `BRANCH-RECONCILE-STORE-SETTLED-REPLAY-INTEGRITY-OR-RETURN@v2`, `BRANCH-RECONCILE-RECLAIMED-RECORD-INTEGRITY-REFUSED@v2`, `BRANCH-RECONCILE-SEED-HOST-PORT-ERROR-PROPAGATED@v2`, `BRANCH-RECONCILE-POST-INVOKE-OUTPUT-CONFORMANCE-REFUSED@v2`, `BRANCH-RECONCILE-IN-FLIGHT-COMPLETED-SUCCESS@v2`.

3. **`packages/seed-host-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `SeedHostPortSubstitute` `tracing` bullet, specify `#[cfg(test)]` verification of `"seed_host_substitute_invoke"` spans, outcome events, and all 6 setting-named events (`"plan_params.capacity_quota"`, `"declaration.max_object_swarm_locators"`, `"declaration.max_pin_verified_slices"`, `"declaration.max_evicted_roots_per_call"`, `"declaration.max_archive_holding_records"`, `"store_plan_params.timing_policy.lease_duration_millis"`) exclusively via `telemetry_capture::capture::arm` (target `"seed_host_port::port_substitute"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `SW-04@v2`, `SW-05@v2`.
   - Version all **14** `ISeedHostPort::invoke` branches (`src/port_substitute/mod.rs:212-279`) to `@v2`: `BRANCH-INVOKE-OUTER-PRE-EFFECT-UNAVAILABLE@v2`, `BRANCH-INVOKE-OUTER-PRE-EFFECT-VALUE-REJECTED@v2`, `BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-OR-SCOPE-REFUSED@v2`, `BRANCH-INVOKE-RECEIPT-DECODE-OR-FINGERPRINT-REFUSED@v2`, `BRANCH-INVOKE-LEASE-CONFLICT-MISMATCH-SUPERSEDED-OR-REPLAY@v2`, `BRANCH-INVOKE-OBSERVED-NO-EFFECT-REFUSAL-SETTLED@v2`, `BRANCH-INVOKE-AMBIGUOUS-IN-FLIGHT-AFTER-LEASE@v2`, `BRANCH-INVOKE-PIN-CUSTODY-QUOTA-OR-METADATA-REFUSED@v2`, `BRANCH-INVOKE-PIN-CUSTODY-COMMITTED-OR-PROVISIONAL@v2`, `BRANCH-INVOKE-FINALIZE-AND-COMPENSATE-SAGA-SETTLEMENT@v2`, `BRANCH-INVOKE-UPDATE-POLICY-AND-EVICT-VOLUNTARY@v2`, `BRANCH-INVOKE-CHALLENGE-CUSTODY-FAILED-OR-VERIFIED@v2`, `BRANCH-INVOKE-INSPECT-ARCHIVE-VISIBLE-SNAPSHOT@v2`, `BRANCH-INVOKE-POST-SETTLEMENT-RESPONSE-DROPPED@v2`.

4. **Follow-on `revise` obligations (coupled `{call, reconcile}` first, then `port_substitute`):**
   - In coupled `{call, reconcile}`: delete `src/call/test_tracing.rs` and remove `#[cfg(test)] mod test_tracing;` from `src/call/mod.rs`; migrate `call/` onto `telemetry_capture::capture::arm` covering all 4 `@v2` branches; add `telemetry_capture::capture::arm` assertions in `reconcile/` covering all 11 `@v2` branches; update out-of-date `Covers:` headers across `call/` and `reconcile/`; remove the mutual `Coupled:` lines from `call/mod.rs` and `reconcile/mod.rs`.
   - In `port_substitute`: add `telemetry_capture::capture::arm` assertions covering all 14 `@v2` branches + all 6 setting-named events, and update out-of-date `Covers:` headers across `port_substitute/`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/seed-host-port/src/call`, `packages/seed-host-port/src/reconcile`, `packages/seed-host-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `seed_host_port::{call,reconcile,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only and removing unused `subtle` alters zero public API or production dependency):**
  - **Built:** **None.**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`seed_host_port::call`, `mod.rs:224`) and `packages/plan-orchestrator/src/completer` (`seed_host_port::reconcile`, `mod.rs:104`; `seed_host_port::port_substitute`, `mod.rs:123`).
- **Unaffected sibling and downstream folders on disk (zero references to `seed_host_port::{call,reconcile,port_substitute}`):**
  - **Built:** `packages/seed-host-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold` (`seed_host_port::{declaration,acceptance}` only).
- **Coupled revision set:** **Yes — `{packages/seed-host-port/src/call, packages/seed-host-port/src/reconcile}`** (mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines; `packages/seed-host-port/src/port_substitute` sits strictly downstream of both and revises immediately after).
