# Migrate `firewall-port/{call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/firewall-port/src/call`, `packages/firewall-port/src/reconcile`, `packages/firewall-port/src/port_substitute`
- **Held paths:** `packages/firewall-port/src/call`, `packages/firewall-port/src/reconcile`, `packages/firewall-port/src/port_substitute`
- **Raised from:** `packages/firewall-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/host-service-and-redirect-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/host-service-and-redirect-ports.md` (`### Import: telemetry-capture`, lines 19–21; Components table, lines 51–53) already declares `telemetry-capture` (`dev-dependencies` / `test-support` only) on `firewall-port/call`, `firewall-port/reconcile`, and `firewall-port/port_substitute`. All 7 folders of `packages/firewall-port` are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing`), and `packages/firewall-port/Cargo.toml` has **zero** unused crate dependencies.
- **Defects verified across `packages/firewall-port`:**
  1. `packages/firewall-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/firewall-port/src/call` (built):** `src/call/test_harness.rs` defines local `IdleInterestSubscriber` and `CapturingTracingSubscriber`, calls `set_global_default(IdleInterestSubscriber)`, `with_default`, and `rebuild_interest_cache()`, locks `TELEMETRY_CAPTURE_LOCK`, omits telemetry assertions on 3 branches, and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/firewall-port/src/reconcile` (built):** `src/reconcile/test_telemetry_harness.rs` defines local `IdleInterestSubscriber` and `CapturingTracingSubscriber`, calls `set_global_default(IdleInterestSubscriber)`, `with_default`, and `rebuild_interest_cache()`, locks `TELEMETRY_CAPTURE_LOCK`, asserts telemetry in only 3 test files across 22 branches, and `src/reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  4. **`packages/firewall-port/src/port_substitute` (built):** `src/port_substitute/test_harness.rs` defines local `IdleInterestSubscriber` and `CapturingTracingSubscriber`, calls `set_global_default(IdleInterestSubscriber)`, `with_default`, and `rebuild_interest_cache()`, locks `TELEMETRY_CAPTURE_LOCK`, asserts telemetry only in `test_invoke_intake_and_query.rs`, and `src/port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  - Because all three folders compile into the same `firewall-port` unit-test binary and all three independently call `set_global_default(IdleInterestSubscriber)`, `{call, reconcile, port_substitute}` form a single **coupled revision set** (`//! Coupled:`).

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/firewall-port/Cargo.toml`:** Add under `[dev-dependencies]` alphabetically after `subtle.workspace = true` (leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`, `port_substitute`)

1. **`packages/firewall-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile`, `crate::port_substitute` `` (removed on coupled `revise`).
   - Under `Direct tracing instrumentation on invoke_firewall`, specify `#[cfg(test)]` verification of `"firewall_port.call"` spans and `INFO`/`WARN` outcome events exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber`, zero `set_global_default`/`with_default`/`rebuild_interest_cache`, and zero `TELEMETRY_CAPTURE_LOCK`.
   - Version `Requirements:` tags: `SI-19@v2`, `ST-06@v2`.
   - Version all **6** `invoke_firewall` branches (`src/call/mod.rs:96-119`) to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-PAYLOAD-ADMISSION-REFUSED@v2`, `BRANCH-CALL-FRESH-ACCEPTANCE-REFUSED@v2`, `BRANCH-CALL-RESUME-ACCEPTANCE-REFUSED@v2`, `BRANCH-CALL-PORT-ERROR@v2`, `BRANCH-CALL-PORT-SUCCESS@v2`.

2. **`packages/firewall-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call`, `crate::port_substitute` `` (removed on coupled `revise`).
   - Under `Lease-ownership division and direct tracing instrumentation`, specify `#[cfg(test)]` verification of `"firewall_port.reconcile"` spans, `INFO`/`WARN` outcome events, and `"timing_policy.lease_duration_millis"` setting-named events exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber`, zero `set_global_default`/`with_default`/`rebuild_interest_cache`, and zero `TELEMETRY_CAPTURE_LOCK`.
   - Version `Requirements:` tags: `XA-03@v2`, `SI-19@v2`, `ST-06@v2`.
   - Version all **22** `reconcile_firewall` branches (`src/reconcile/mod.rs:155-229`) to `@v2`: `BRANCH-RECONCILE-UNREGISTERED-FIREWALL-MEMBER@v2`, `BRANCH-RECONCILE-READ-ONLY-STAGE-REFUSED@v2`, `BRANCH-RECONCILE-ZERO-TIMESTAMP-REFUSED@v2`, `BRANCH-RECONCILE-SAGA-RUN-KEY-REFUSED@v2`, `BRANCH-RECONCILE-EXECUTION-SCOPE-REFUSED@v2`, `BRANCH-RECONCILE-RULE-SPEC-PLAN-MISMATCH@v2`, `BRANCH-RECONCILE-PRINCIPAL-RECEIPT-REFUSED@v2`, `BRANCH-RECONCILE-COMPOSITION-REFUSED@v2`, `BRANCH-RECONCILE-RESUME-STORE-ERROR@v2`, `BRANCH-RECONCILE-RESUME-UNEXPECTED-STORE-OUTPUT@v2`, `BRANCH-RECONCILE-SETTLED-REPLAY-NONCONFORMANT@v2`, `BRANCH-RECONCILE-SETTLED-REPLAY-SUCCESS@v2`, `BRANCH-RECONCILE-RECLAIMED-CUSTODY-OR-FINGERPRINT-INVALID@v2`, `BRANCH-RECONCILE-MEMBER-MISSING-QUERY-FORM@v2`, `BRANCH-RECONCILE-HOST-QUERY-ERROR-OR-NONCONFORMANT@v2`, `BRANCH-RECONCILE-CONTRADICTORY-HOST-STATE-SETTLED@v2`, `BRANCH-RECONCILE-OBSERVED-ON-HOST-SETTLED@v2`, `BRANCH-RECONCILE-REEXECUTE-DEFINITIVE-REFUSAL-SETTLED@v2`, `BRANCH-RECONCILE-REEXECUTE-POST-EFFECT-FAILURE-SETTLED@v2`, `BRANCH-RECONCILE-REEXECUTE-UNSETTLED-PORT-FAILURE@v2`, `BRANCH-RECONCILE-REEXECUTE-NONCONFORMANT-OR-SETTLE-STORE-ERROR@v2`, `BRANCH-RECONCILE-REEXECUTE-AND-SETTLE-SUCCESS@v2`.

3. **`packages/firewall-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call`, `crate::reconcile` `` (removed on coupled `revise`).
   - Under `FirewallPortSubstitute`'s `tracing` bullet, specify `#[cfg(test)]` verification of `"firewall_port.port_substitute.invoke"` spans, `INFO`/`WARN` outcome events, and setting-named events (`"declaration.admitted_port_envelope"`, `"declaration.max_explicit_range_ports"`, `"timing_policy.lease_duration_millis"`) exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber`, zero `set_global_default`/`with_default`/`rebuild_interest_cache`, and zero `TELEMETRY_CAPTURE_LOCK`.
   - Version `Requirements:` tags: `SI-19@v2`, `ST-06@v2`, `XA-03@v2`.
   - Version all **10** `IFirewallPort::invoke` branches (`src/port_substitute/mod.rs:104-146`) to `@v2`: `BRANCH-INVOKE-PAYLOAD-OR-COMPOSITION-REFUSED@v2`, `BRANCH-INVOKE-RECEIPT-DECODE-REFUSED@v2`, `BRANCH-INVOKE-OUTER-DAEMON-UNAVAILABLE@v2`, `BRANCH-INVOKE-READ-ONLY-QUERY@v2`, `BRANCH-INVOKE-STANDARD-STORE-PRE-EFFECT-OR-REPLAY@v2`, `BRANCH-INVOKE-RECLAIMED-LEASE-FENCE-OR-MISSING-STAGED-SPEC@v2`, `BRANCH-INVOKE-PRE-MUTATION-CRASH-IN-FLIGHT@v2`, `BRANCH-INVOKE-DEFINITIVE-PRIVILEGE-CONSENT-OR-STATE-REFUSAL@v2`, `BRANCH-INVOKE-POST-MUTATION-CRASH-OR-ROLLBACK-FAILURE@v2`, `BRANCH-INVOKE-MUTATION-COMMIT-AND-SETTLE-SUCCESS@v2`.

4. **Follow-on coupled `revise` obligations (`{call, reconcile, port_substitute}`):**
   - Remove all local subscriber/lock/capture machinery from `src/call/test_harness.rs`, `src/reconcile/test_telemetry_harness.rs`, and `src/port_substitute/test_harness.rs`.
   - Migrate existing and add missing `telemetry_capture::capture::arm` assertions covering all **6** `@v2` `call` branches, all **22** `@v2` `reconcile` branches, and all **10** `@v2` `port_substitute` branches, update out-of-date `Covers:` headers, and remove mutual `Coupled:` lines from all three `mod.rs` files.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/firewall-port/src/call`, `packages/firewall-port/src/reconcile`, `packages/firewall-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `firewall_port::{call,reconcile,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`firewall_port::call`) and `packages/plan-orchestrator/src/completer` (`firewall_port::{reconcile,port_substitute}`).
- **Unaffected sibling and other downstream folders on disk:**
  - **Built:** `packages/firewall-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold` (`firewall_port::{declaration,acceptance}` only).
- **Coupled revision set:** **Yes — `{packages/firewall-port/src/call, packages/firewall-port/src/reconcile, packages/firewall-port/src/port_substitute}`** (mutual backticked ``//! Coupled: `` lines across all three `mod.rs` files).
