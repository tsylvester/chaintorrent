# Migrate `custody-port/{call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/custody-port/src/call`, `packages/custody-port/src/reconcile`, `packages/custody-port/src/port_substitute`
- **Held paths:** `packages/custody-port/src/call`, `packages/custody-port/src/reconcile`, `packages/custody-port/src/port_substitute`
- **Raised from:** `packages/custody-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/custody-and-identity-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/custody-and-identity-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `custody-port/call`, `custody-port/reconcile`, and `custody-port/port_substitute`. All 7 folders of `packages/custody-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `reconcile`, `port_substitute`) are **built** on disk (the first 4 emit zero `tracing`), and `packages/custody-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/custody-port`:**
  1. `packages/custody-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/custody-port/src/call` (built):** `src/call/test_telemetry_harness.rs` defines a local `ThreadRoutedTelemetrySubscriber`, calls `set_global_default` / `set_default` / `rebuild_interest_cache()`, asserts telemetry on only 2 of the 9 `call_custody` branches, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/custody-port/src/reconcile` (built):** Emits `"custody_reconcile"` spans, outcome events, and `"timing_policy.lease_duration_millis"` setting-named events across all 20 `reconcile_custody` branches with zero `telemetry_capture::capture::arm` assertions, and `reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`. Because `call` and `reconcile` are independent sibling folders in the shared `custody-port` unit-test binary and `call/test_telemetry_harness.rs` installs `set_global_default`, `{custody_port::call, custody_port::reconcile}` form a coupled revision set so `call`'s local `set_global_default` is removed atomically with `reconcile` arming `telemetry_capture::capture::arm`.
  4. **`packages/custody-port/src/port_substitute` (built):** Emits `"custody_substitute_invoke"` spans and outcome events across all 18 `ICustodyPort::invoke` branches with zero `telemetry_capture::capture::arm` assertions, and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/custody-port/Cargo.toml`:** Add under `[dev-dependencies]` (leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`, `port_substitute`)

1. **`packages/custody-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by coupled `revise`).
   - Specify `#[cfg(test)]` verification of `"custody_port.call_custody"` spans and outcome events exclusively via `telemetry_capture::capture::arm` with zero local subscriber or harness.
   - Version `Requirements:` tags `IW-02@v3`, `IW-04@v3`, `IW-05@v3`, `CR-07@v3`.
   - Version all 9 `call_custody` branches to `@v2`: `BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-REFUSE-INVALID-EXECUTION-IDEMPOTENCY-KEY@v2`, `BRANCH-CALL-REFUSE-READ-ONLY-RESUME-BY-KEY@v2`, `BRANCH-CALL-REFUSE-RESUME-PLAN-UNACCEPTED-BY-DECLARATION@v2`, `BRANCH-CALL-REFUSE-FRESH-INPUT-FORM-PROJECTION@v2`, `BRANCH-CALL-REFUSE-FRESH-ACCEPTANCE@v2`, `BRANCH-CALL-PROPAGATE-PORT-ERROR-INTACT@v2`, `BRANCH-CALL-REFUSE-MALFORMED-OR-MISMATCHED-EMITTED-OUTPUT@v2`, `BRANCH-CALL-FRESH-AND-RESUME-SUCCESS@v2`.

2. **`packages/custody-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Specify `#[cfg(test)]` verification of `"custody_reconcile"` spans, outcome events, and `"timing_policy.lease_duration_millis"` events exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags `XA-03@v2`, `IW-02@v2`, `IW-04@v2`, `IW-05@v2`.
   - Version all 20 `reconcile_custody` branches to `@v2`: `BRANCH-RECONCILE-REFUSE-ZERO-START-TIMESTAMP@v2`, `BRANCH-RECONCILE-REFUSE-UNSELECTED-CUSTODY-MEMBER@v2`, `BRANCH-RECONCILE-REFUSE-READ-ONLY-OPERATION@v2`, `BRANCH-RECONCILE-REFUSE-EXECUTION-KEY-SCOPE-MISMATCH@v2`, `BRANCH-RECONCILE-REFUSE-VERIFICATION-EXPECTATION-OPERATION-MISMATCH@v2`, `BRANCH-RECONCILE-REFUSE-CUSTODY-ACCEPTANCE@v2`, `BRANCH-RECONCILE-REFUSE-INELIGIBLE-CUSTODIED-SLOT@v2`, `BRANCH-RECONCILE-REFUSE-INCOMPATIBLE-OUTCOME-FORM-OR-VERSION@v2`, `BRANCH-RECONCILE-PROPAGATE-RESUME-STORE-ERROR@v2`, `BRANCH-RECONCILE-UNEXPECTED-STORE-OUTPUT-VARIANT@v2`, `BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY@v2`, `BRANCH-RECONCILE-REFUSE-RECLAIMED-DEDUPLICATION-MISMATCH@v2`, `BRANCH-RECONCILE-CUSTODY-LIVE-LEASE-CONFLICT@v2`, `BRANCH-RECONCILE-DEFINITIVE-NO-EFFECT-SETTLED@v2`, `BRANCH-RECONCILE-SETTLED-POST-EFFECT-OBSERVED@v2`, `BRANCH-RECONCILE-SETTLEMENT-STORE-FAILURE-AFTER-CUSTODY-ERROR@v2`, `BRANCH-RECONCILE-UNRESOLVABLE-AMBIGUOUS-PORT-FAILURE@v2`, `BRANCH-RECONCILE-UNRESOLVABLE-OUTPUT-OR-EXPECTATION-VIOLATION@v2`, `BRANCH-RECONCILE-PROPAGATE-COMMIT-SETTLEMENT-STORE-ERROR@v2`, `BRANCH-RECONCILE-COMMITTED-SUCCESS@v2`.

3. **`packages/custody-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"custody_substitute_invoke"` spans and outcome events exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags `IW-02@v2`, `IW-04@v2`, `IW-05@v2`, `CR-07@v2`, `XA-03@v2`.
   - Version all 18 `ICustodyPort::invoke` branches to `@v2`: `BRANCH-INVOKE-REFUSE-INVALID-KEY-SCOPE@v2`, `BRANCH-INVOKE-REFUSE-OUTER-EDGE-KEYRING-LOCKED-OR-OFFLINE@v2`, `BRANCH-INVOKE-REFUSE-OUTER-EDGE-CONTENDED-LEASE@v2`, `BRANCH-INVOKE-REFUSE-OUTER-EDGE-IN-FLIGHT-INTERRUPTED@v2`, `BRANCH-INVOKE-REFUSE-FRESH-FORM-ACCEPTANCE-OR-RECEIPT-DECODE@v2`, `BRANCH-INVOKE-REFUSE-KEY-PAYLOAD-MISMATCH-OR-REPLAYED-FAILURE@v2`, `BRANCH-INVOKE-FRESH-SETTLED-OUTPUT-REPLAY@v2`, `BRANCH-INVOKE-PROVISION-ROOT-AND-DEVICE-SECRETS@v2`, `BRANCH-INVOKE-STORE-ERASED-RZ-ISSUANCE-DIGEST-MISMATCH@v2`, `BRANCH-INVOKE-STORE-ERASED-RZ-ISSUANCE-COMMITTED@v2`, `BRANCH-INVOKE-PERSIST-AND-READ-ENTITLEMENT-OR-MISSING-ENVELOPE@v2`, `BRANCH-INVOKE-VERIFY-UPGRADE-IDENTITY-OR-DECRYPTION-FAILURE@v2`, `BRANCH-INVOKE-VERIFY-UPGRADE-STAGED-AND-FINALIZED@v2`, `BRANCH-INVOKE-RECOVER-ROOT-BINDING-MISMATCH@v2`, `BRANCH-INVOKE-RECOVER-ROOT-FROM-HOLDER-SEED-SUCCESS@v2`, `BRANCH-INVOKE-PURGE-REVOKED-DEVICE-CUSTODY@v2`, `BRANCH-INVOKE-READ-CUSTODIED-MATERIAL-AND-MISSING-RECORD@v2`, `BRANCH-INVOKE-RESUME-BY-KEY-SETTLED-IN-FLIGHT-OR-MISSING@v2`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/custody-port/src/call`, `packages/custody-port/src/reconcile`, `packages/custody-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `custody_port::{call,reconcile,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/{saga_runner,completer}`.
- **Unaffected sibling folders:** `packages/custody-port/src/{declaration,error,port,acceptance}`.
- **Coupled revision set:** **Yes** — `{packages/custody-port/src/call, packages/custody-port/src/reconcile}` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together first; `packages/custody-port/src/port_substitute` sits downstream of both and revises immediately after.
