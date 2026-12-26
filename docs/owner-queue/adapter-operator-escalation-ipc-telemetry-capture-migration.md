# Add `telemetry-capture/capture` Verification to `adapter-operator-escalation-ipc/{settings,declaration}` and Cross-Reference to `adapter-operator-escalation-ipc/adapter`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-operator-escalation-ipc/src/settings`, `packages/adapter-operator-escalation-ipc/src/declaration`, `packages/adapter-operator-escalation-ipc/src/adapter`
- **Held paths:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-operator-escalation-ipc/src/settings`, `packages/adapter-operator-escalation-ipc/src/declaration`, `packages/adapter-operator-escalation-ipc/src/adapter`
- **Raised from:** `packages/adapter-operator-escalation-ipc` (Story 1 `US-DEV-SELF-HOST` Ring 3a adapter `telemetry-capture` audit, restated against `57c498ab` and `efbf2b01`: `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/process-and-custody-adapters.md`)

## Rules Basis (`57c498ab` and `efbf2b01`)

- Adapters report what built code does: every port operation and every call into the application runs in a span with a structured outcome event (carrying disposition and refusal detail as identifiers and form descriptors), and every elapsed deadline, retry, reached bound, or lapsed lease emits a structured event naming the setting that governed it.
- The collector timestamps each span and event; a duration is calculated by whoever reads them. **No adapter code measures, stores, or reports a duration**; operational `clock-port` use (deadlines, retry waits, timestamps) is preserved using the split `clock-port` contract (direct read with no deadline, separate future-returning wait with deadline).
- `tracing` is used inside adapter packages and `telemetry-capture`. Tests assert adapter instrumentation exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`).

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-adapters.md` (`### Import: telemetry-capture`, line 22, and Components table row line 73) declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-operator-escalation-ipc/adapter`, while omitting it on `adapter-operator-escalation-ipc/settings` (line 70) and `adapter-operator-escalation-ipc/declaration` (line 71). All 4 folders of `packages/adapter-operator-escalation-ipc` are **built** on disk (`error` emits zero `tracing`), `Cargo.toml` already declares `telemetry-capture` in `[dev-dependencies]` with zero unused crate dependencies, and zero local `tracing::Subscriber` exists anywhere in the package.
- **Defects verified in `packages/adapter-operator-escalation-ipc`:**
  1. **`packages/adapter-operator-escalation-ipc/src/settings` (built):** Wraps `admit_ipc_operator_escalation_settings` in `tracing::debug_span!("admit_ipc_operator_escalation_settings", ...)` and emits `tracing::warn!` / `tracing::debug!` events with zero `#![cfg_attr(test, ...)]` cross-reference, zero `telemetry_capture::capture::arm` assertions, and missing `telemetry-capture` (`test-support`) in `docs/planning/dependency-map/process-and-custody-adapters.md` lines 22 and 70.
  2. **`packages/adapter-operator-escalation-ipc/src/declaration` (built):** Emits a `tracing::debug!` admission event in `declare_ipc_operator_escalation` (`mod.rs:428`) with zero `#![cfg_attr(test, ...)]` cross-reference, zero `telemetry_capture::capture::arm` assertions, and missing `telemetry-capture` (`test-support`) in `docs/planning/dependency-map/process-and-custody-adapters.md` lines 22 and 71.
  3. **`packages/adapter-operator-escalation-ipc/src/adapter` (built):** Already asserts spans, outcome events, and setting-named events via `telemetry_capture::capture::arm`, but `src/adapter/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` (plain backticks at line 47 only).

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/process-and-custody-adapters.md` (apply in Step 2):**
  1. Under `### Import: telemetry-capture` (line 22), expand `adapter-operator-escalation-ipc/adapter` to `adapter-operator-escalation-ipc/{settings,declaration,adapter}`.
  2. In the `Components` table rows for `adapter-operator-escalation-ipc/settings` (line 70) and `adapter-operator-escalation-ipc/declaration` (line 71), append `, [telemetry-capture](#import-telemetry-capture) (`test-support`)` to `Depends on`.
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-operator-escalation-ipc/Cargo.toml`, `fuzz/Cargo.toml`, and `src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folders (`settings`, `declaration`, `adapter`)

Apply after Step 2 lands (together with the Step 3 `clock-port` split update where `declaration`/`error`/`adapter` call `clock-port`):

1. **`packages/adapter-operator-escalation-ipc/src/settings/mod.rs`:**
   - Directly after lines 1–4, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Document `admit_ipc_operator_escalation_settings`'s adapter `tracing` instrumentation (spans and events only, **zero durations or timers**) verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_operator_escalation_ipc::settings"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up.
   - Version `Requirements:` tags `XA-04@v2`, `RO-05@v2` (or next `@vN` after Step 2).
   - Version all 9 `admit_ipc_operator_escalation_settings` branches to `@v2`: `BRANCH-ADMIT-SETTINGS-NOT-JSON-OBJECT@v2`, `BRANCH-ADMIT-SETTINGS-UNKNOWN-FIELD@v2`, `BRANCH-ADMIT-SETTINGS-MISSING-REQUIRED-FIELD@v2`, `BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE@v2`, `BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-OR-TRANSPORT@v2`, `BRANCH-ADMIT-SETTINGS-INVALID-SINK-ENDPOINT@v2`, `BRANCH-ADMIT-SETTINGS-BOUND-OUT-OF-RANGE@v2`, `BRANCH-ADMIT-SETTINGS-VALID-WITH-DEFAULTS@v2`, `BRANCH-ADMIT-SETTINGS-VALID-EXPLICIT@v2`.

2. **`packages/adapter-operator-escalation-ipc/src/declaration/mod.rs`:**
   - Directly after line 4, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Document `declare_ipc_operator_escalation`'s secret-free `tracing::debug!` admission event (**zero durations or timers**) verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_operator_escalation_ipc::declaration"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up.
   - Version `Requirements:` tags `XA-03@v2`, `XA-04@v2`, `RO-05@v2` (or next `@vN` after Step 2).
   - Version `BRANCH-DECLARE-ADAPTER-VALID` -> `BRANCH-DECLARE-ADAPTER-VALID@v2`.

3. **`packages/adapter-operator-escalation-ipc/src/adapter/mod.rs`:**
   - Directly below lines 6–9, add `#![cfg_attr(test, doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Ensure zero telemetry duration/timer obligations remain (preserving operational `clock-port` use only, under Step 3's split clock contract).

4. **Follow-on `revise` obligations (`settings`, `declaration`, and `adapter` for split `clock-port` if applicable):**
   - Add `telemetry_capture::capture::arm` assertions in `settings/` (all 9 `@v2` branches) and `declaration/` (`BRANCH-DECLARE-ADAPTER-VALID@v2`), and update out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/adapter-operator-escalation-ipc/src/settings`, `packages/adapter-operator-escalation-ipc/src/declaration`, `packages/adapter-operator-escalation-ipc/src/adapter`.
- **Sibling folder entering post-commit cross-reference `validate` (zero edits):** `packages/adapter-operator-escalation-ipc/src/error` (built; cross-references `[`crate::declaration`]`).
- **Downstream workspace folders:** Zero downstream workspace packages on disk depend on or cross-reference `adapter-operator-escalation-ipc`.
- **Coupled revision set:** None (zero local `tracing::Subscriber`; add no `Coupled:` line).
