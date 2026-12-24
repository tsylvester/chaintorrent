# Add `telemetry-capture` to `discovery-port/{admit_peers,aggregate}` in Dependency Map and Migrate `discovery-port/{admit_peers,aggregate,call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/ledger-and-swarm-ports.md`, `packages/discovery-port/src/admit_peers`, `packages/discovery-port/src/aggregate`, `packages/discovery-port/src/call`, `packages/discovery-port/src/port_substitute`
- **Held paths:** `docs/planning/dependency-map/ledger-and-swarm-ports.md`, `packages/discovery-port/src/admit_peers`, `packages/discovery-port/src/aggregate`, `packages/discovery-port/src/call`, `packages/discovery-port/src/port_substitute`
- **Raised from:** `packages/discovery-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/ledger-and-swarm-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/ledger-and-swarm-ports.md` lines 20–22 (`### Import: telemetry-capture`) and lines 72–73 (Components table) declare `telemetry-capture` (`test-support`) on `discovery-port/call` and `discovery-port/port_substitute`, while lines 22, 70, and 71 omit `telemetry-capture` (`test-support`) on `discovery-port/admit_peers` and `discovery-port/aggregate` even though both built folders emit `tracing` instrumentation. All 8 folders of `packages/discovery-port` (`declaration`, `error`, `port`, `acceptance`, `admit_peers`, `aggregate`, `call`, `port_substitute`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/discovery-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `docs/planning/dependency-map/ledger-and-swarm-ports.md` and `packages/discovery-port`:**
  1. `docs/planning/dependency-map/ledger-and-swarm-ports.md` lines 22, 70, and 71 omit `telemetry-capture` (`test-support`) for `discovery-port/admit_peers` and `discovery-port/aggregate`.
  2. `packages/discovery-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  3. **`packages/discovery-port/src/admit_peers` (built):** Emits setting-named `tracing::warn!` events (`"max_aggregated_candidates"`, `"max_candidates_per_source"`) across 3 `admit_peers` branches with zero `telemetry_capture::capture::arm` assertions, and `admit_peers/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  4. **`packages/discovery-port/src/aggregate` (built):** Emits `"discovery_port.aggregate"` spans, outcome/isolation events, and `"max_candidates_per_source"` events across all 9 `aggregate_discovery` branches with zero `telemetry_capture::capture::arm` assertions, and `aggregate/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  5. **`packages/discovery-port/src/call` (built):** `src/call/test_telemetry_harness.rs` defines local `ThreadRouterSubscriber`, calls `set_global_default` / `set_default`, wraps capture in `ThreadRoutedTelemetryGuard`, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  6. **`packages/discovery-port/src/port_substitute` (built):** `src/port_substitute/test_helpers.rs` defines local `RouterSubscriber`, calls `set_global_default` / `set_default`, wraps capture in `TelemetryCaptureGuard` (covering only 2 of 11 `invoke` branches), and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  - Because `call/test_telemetry_harness.rs` and `port_substitute/test_helpers.rs` both call `set_global_default` inside the shared `discovery-port` unit-test binary, `{admit_peers, aggregate, call, port_substitute}` form a single coupled revision set.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/ledger-and-swarm-ports.md`:**
  1. Line 22 (`### Import: telemetry-capture`): update `- **Consumed by (\`dev-dependencies\` / \`test-support\` only):**` to `` `{chain,storage,transport,discovery,seed-host}-port/{call,port_substitute}`, `chain-port/quorum_view`, `discovery-port/{admit_peers,aggregate}`, `seed-host-port/reconcile` ``.
  2. Line 70 (`discovery-port/admit_peers` row) and line 71 (`discovery-port/aggregate` row): append `, [telemetry-capture](#import-telemetry-capture) (\`test-support\`)` to `Depends on`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/discovery-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `protocol-products`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`admit_peers`, `aggregate`, `call`, `port_substitute`)

1. **`packages/discovery-port/src/admit_peers/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of setting-named `tracing::warn!` bound events (`"max_aggregated_candidates"`, `"max_candidates_per_source"`) exclusively via `telemetry_capture::capture::arm` (target `"discovery_port::admit_peers"`, bounded `max_records`, zero local subscriber or harness).
   - Add ``//! Coupled: `crate::aggregate`, `crate::call`, `crate::port_substitute` `` (removed by coupled `revise`).
   - Version `Requirements:` tag `SW-02@v2`.
   - Version the 3 setting-named-event branches to `@v2`: `BRANCH-EXISTING-SET-FORM-SOURCE-OR-BOUND-REFUSAL@v2`, `BRANCH-BATCH-SOURCE-CANDIDATE-LIMIT-EXCEEDED@v2`, `BRANCH-AGGREGATED-CAPACITY-BOUNDED-RETENTION@v2`.

2. **`packages/discovery-port/src/aggregate/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"discovery_port.aggregate"` spans, outcome/isolation events, and setting-named bound events exclusively via `telemetry_capture::capture::arm`.
   - Add ``//! Coupled: `crate::admit_peers`, `crate::call`, `crate::port_substitute` `` (removed by coupled `revise`).
   - Version `Requirements:` tag `SW-02@v2`.
   - Version all 9 `aggregate_discovery` branches to `@v2`: `BRANCH-UNSUPPORTED-RESUME-ENVELOPE@v2`, `BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL@v2`, `BRANCH-MISSING-CONFIGURED-MEMBER-PORT@v2`, `BRANCH-PRE-DISPATCH-QUERY-OR-EXISTING-SET-REFUSAL@v2`, `BRANCH-CONCURRENT-MEMBER-IMMEDIATE-STAGE-ABORT@v2`, `BRANCH-PARTIAL-SOURCE-ISOLATION-WITH-SIBLING-SUCCESS@v2`, `BRANCH-SOURCE-FAILURE-ATTRIBUTION-CONFLICT@v2`, `BRANCH-ALL-CONFIGURED-SOURCES-EXHAUSTED@v2`, `BRANCH-ALL-CONFIGURED-SOURCES-CLEAN-UNION@v2`.

3. **`packages/discovery-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"discovery_port.call"` spans, outcome events, and `reached_bound_setting = Some("max_aggregated_candidates")` exclusively via `telemetry_capture::capture::arm` with zero local subscriber or harness.
   - Add ``//! Coupled: `crate::admit_peers`, `crate::aggregate`, `crate::port_substitute` `` (removed by coupled `revise`).
   - Version `Requirements:` tag `SW-02@v2`.
   - Version all 7 `call_discovery` branches to `@v2`: `BRANCH-CALL-UNSUPPORTED-RESUME-ENVELOPE@v2`, `BRANCH-CALL-UNSELECTED-SINGLE-MEMBER@v2`, `BRANCH-CALL-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL@v2`, `BRANCH-CALL-CONFIGURED-STAGE-PROPAGATE-ERROR@v2`, `BRANCH-CALL-CONFIGURED-STAGE-SUCCESS@v2`, `BRANCH-CALL-SINGLE-MEMBER-PROPAGATE-ERROR@v2`, `BRANCH-CALL-SINGLE-MEMBER-SUCCESS@v2`.

4. **`packages/discovery-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"discovery_port.substitute.invoke"` spans, outcome/fault events, and setting-named events (`"request_deadline"`, `"max_candidates_per_query"`, `"max_candidates_per_source"`) exclusively via `telemetry_capture::capture::arm` with zero local subscriber or harness.
   - Add ``//! Coupled: `crate::admit_peers`, `crate::aggregate`, `crate::call` `` (removed by coupled `revise`).
   - Version `Requirements:` tag `SW-02@v2`.
   - Version all 11 `<DiscoveryPortSubstitute as IDiscoveryPort>::invoke` branches to `@v2`: `BRANCH-INVOKE-LOCK-POISONED@v2`, `BRANCH-INVOKE-UNSUPPORTED-RESUME-ENVELOPE@v2`, `BRANCH-INVOKE-UNSELECTED-MEMBER@v2`, `BRANCH-INVOKE-PRE-DECODE-QUERY-RECEIPT-REFUSAL@v2`, `BRANCH-INVOKE-MALFORMED-LOCATOR-VALUE-REFUSAL@v2`, `BRANCH-INVOKE-DIVERGENT-MULTI-HOMED-ROOT-REFUSAL@v2`, `BRANCH-INVOKE-OUTER-EDGE-FAULT-MEMBER-SOURCE@v2`, `BRANCH-INVOKE-MALICIOUS-BATCH-INJECTION@v2`, `BRANCH-INVOKE-SEEDER-MAP-CHAIN-LOCATOR-FAILURE@v2`, `BRANCH-INVOKE-AVAILABLE-SEEDED-ENDPOINT-POLICY-REFUSAL@v2`, `BRANCH-INVOKE-AVAILABLE-BOUNDED-BATCH-SUCCESS@v2`.

5. **Follow-on coupled `revise` obligations (`{admit_peers, aggregate, call, port_substitute}`):**
   - Remove all local subscriber/capture items from `src/call/test_telemetry_harness.rs` and `src/port_substitute/test_helpers.rs`; add/migrate `telemetry_capture::capture::arm` assertions across all four folders; update out-of-date `Covers:` headers; and remove all four mutual `//! Coupled:` lines.

## Reach and Coupled Revision Set

- **Affected planning document:** `docs/planning/dependency-map/ledger-and-swarm-ports.md` (lines 22, 70, 71).
- **Affected built folders:** `packages/discovery-port/src/admit_peers`, `packages/discovery-port/src/aggregate`, `packages/discovery-port/src/call`, `packages/discovery-port/src/port_substitute`.
- **Existing downstream folders on disk referencing edited folders (`discovery_port::{admit_peers,aggregate,call}`; unaffected):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`src/saga_runner/mod.rs:92–94`).
- **Unaffected sibling and other downstream folders:**
  - **Built:** `packages/discovery-port/src/{declaration,error,port,acceptance}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold`.
- **Coupled revision set:** **Yes — `{packages/discovery-port/src/admit_peers, packages/discovery-port/src/aggregate, packages/discovery-port/src/call, packages/discovery-port/src/port_substitute}`**.
