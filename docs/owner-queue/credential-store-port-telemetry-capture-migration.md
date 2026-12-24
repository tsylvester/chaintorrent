# Migrate `credential-store-port/{call,reconcile,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/credential-store-port/src/call`, `packages/credential-store-port/src/reconcile`, `packages/credential-store-port/src/port_substitute`
- **Held paths:** `packages/credential-store-port/src/call`, `packages/credential-store-port/src/reconcile`, `packages/credential-store-port/src/port_substitute`
- **Raised from:** `packages/credential-store-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/host-service-and-redirect-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/host-service-and-redirect-ports.md` (`### Import: telemetry-capture`, lines 19–21; Components table, lines 44–46) already declares `telemetry-capture` (`dev-dependencies` / `test-support` only) on `credential-store-port/call`, `credential-store-port/reconcile`, and `credential-store-port/port_substitute`. All 7 folders of `packages/credential-store-port` are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing`), and `packages/credential-store-port/Cargo.toml` has **zero** unused crate dependencies.
- **Defects verified across `packages/credential-store-port`:**
  1. `packages/credential-store-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/credential-store-port/src/call` (built):** `src/call/test_tracing.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default(IdleInterestSubscriber)`, `with_default`, and `rebuild_interest_cache()`, locks `TELEMETRY_CAPTURE_LOCK`, runs a 64-iteration `yield_now()` warm-up loop, and `src/call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/credential-store-port/src/reconcile` (built):** `src/reconcile/test_harness.rs` defines local `IdleInterestSubscriber` and `TraceCapture`, calls `set_global_default(IdleInterestSubscriber)`, `with_default`, and `rebuild_interest_cache()`, asserts telemetry in only 3 tests across the 24 `reconcile_credential_store` branches, and `src/reconcile/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`. Because both `call` and `reconcile` install `set_global_default(IdleInterestSubscriber)` in the shared `credential-store-port` unit-test binary, `{credential_store_port::call, credential_store_port::reconcile}` form a coupled revision set.
  4. **`packages/credential-store-port/src/port_substitute` (built):** Emits `"credential_store_substitute_inspect_slot"` and `"credential_store_substitute_invoke"` spans, outcome events, and `"timing_policy.lease_duration_millis"` setting-named events across all 13 `ICredentialStorePort::{inspect_slot, invoke}` branches with **zero** `telemetry_capture::capture::arm` assertions, and `src/port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/credential-store-port/Cargo.toml`:** Add under `[dev-dependencies]` alphabetically after `subtle.workspace = true` (leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `reconcile`, `port_substitute`)

1. **`packages/credential-store-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::reconcile` `` (removed by coupled `revise`).
   - Under `call_credential_store`'s `tracing` description, specify `#[cfg(test)]` verification of `"credential_store_port.call"` spans and `INFO`/`ERROR` outcome events exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, zero `TELEMETRY_CAPTURE_LOCK`, and zero `yield_now()` warm-up loop.
   - Version `Requirements:` tags: `IW-04@v2`, `CR-07@v2`.
   - Version all **9** `call_credential_store` branches (`src/call/mod.rs:70-107`) to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-EXECUTION-SCOPE-OR-RESUME-KEY-MISMATCH@v2`, `BRANCH-CALL-FRESH-HOLDER-PRINCIPAL-FORM-MISMATCH@v2`, `BRANCH-CALL-FRESH-SINGLE-USE-WRAPPING-KEY-FORM-MISMATCH@v2`, `BRANCH-CALL-MEMBER-ERROR-PROPAGATED@v2`, `BRANCH-CALL-OUTPUT-SLOT-FORM-MISMATCH@v2`, `BRANCH-CALL-OUTPUT-RECEIPT-ATTRIBUTION-MISMATCH@v2`, `BRANCH-CALL-FRESH-SUCCESS@v2`, `BRANCH-CALL-RESUME-BY-KEY-SUCCESS@v2`.

2. **`packages/credential-store-port/src/reconcile/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Under `reconcile_credential_store`'s `tracing` bullet, specify `#[cfg(test)]` verification of `"credential_store_reconcile"` spans, `INFO`/`WARN` outcome events, and `"timing_policy.lease_duration_millis"` setting-named events exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` or `set_global_default`/`with_default`/`rebuild_interest_cache`.
   - Version `Requirements:` tags: `XA-03@v2`, `IW-04@v2`, `CR-07@v2`.
   - Version all **24** `reconcile_credential_store` branches (`src/reconcile/mod.rs:127-225`) to `@v2`: `BRANCH-RECONCILE-ZERO-CALL-START-TIMESTAMP@v2`, `BRANCH-RECONCILE-CALL-START-PRECEDES-KEY-ISSUE@v2`, `BRANCH-RECONCILE-NON-IRREVERSIBLE-OPERATION@v2`, `BRANCH-RECONCILE-STAGE-KEY-SCOPE-MISMATCH@v2`, `BRANCH-RECONCILE-UNSELECTED-MEMBER@v2`, `BRANCH-RECONCILE-MEMBER-IDENTIFIER-MISMATCH@v2`, `BRANCH-RECONCILE-UNSUPPORTED-OUTCOME-RECORD-VERSION@v2`, `BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2`, `BRANCH-RECONCILE-RESUME-STORE-ERROR@v2`, `BRANCH-RECONCILE-RESUME-UNEXPECTED-STORE-OUTPUT@v2`, `BRANCH-RECONCILE-SETTLED-REPLAY-INCOMPATIBLE-RECORD@v2`, `BRANCH-RECONCILE-ALREADY-SETTLED-OUTPUT-REPLAY@v2`, `BRANCH-RECONCILE-INSPECT-SLOT-KEYSTORE-ERROR@v2`, `BRANCH-RECONCILE-INSPECT-SLOT-IDENTITY-MISMATCH@v2`, `BRANCH-RECONCILE-OBSERVED-SLOT-FENCING-CONFLICT@v2`, `BRANCH-RECONCILE-OBSERVED-ALREADY-APPLIED-SETTLED@v2`, `BRANCH-RECONCILE-OBSERVED-CONFLICT-SETTLED@v2`, `BRANCH-RECONCILE-INVALID-CUSTODIED-INPUT-COUNT@v2`, `BRANCH-RECONCILE-CUSTODIED-WRAPPER-CONFORMANCE-FAILED@v2`, `BRANCH-RECONCILE-INVOKE-VALUE-REFUSAL-SETTLES-NO-EFFECT@v2`, `BRANCH-RECONCILE-INVOKE-TRANSIENT-OR-POST-CUSTODY-ERROR@v2`, `BRANCH-RECONCILE-EMITTED-OUTPUT-VERIFICATION-FAILED@v2`, `BRANCH-RECONCILE-SETTLE-STORE-ERROR-OR-UNEXPECTED-OUTPUT@v2`, `BRANCH-RECONCILE-REEXECUTED-AND-SETTLED-SUCCESS@v2`.

3. **`packages/credential-store-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `CredentialStorePortSubstitute`'s `tracing` bullet, specify `#[cfg(test)]` verification of `"credential_store_substitute_inspect_slot"` and `"credential_store_substitute_invoke"` spans, `INFO`/`WARN` outcome events, and `"timing_policy.lease_duration_millis"` setting-named events exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags: `IW-04@v2`, `CR-07@v2`, `XA-03@v2`.
   - Version all **13** `ICredentialStorePort::{inspect_slot, invoke}` branches (`src/port_substitute/mod.rs:142-199`) to `@v2`: `BRANCH-INSPECT-SLOT-HOLDER-OR-WIDTH-REFUSED@v2`, `BRANCH-INSPECT-SLOT-OUTER-STATE-REFUSED@v2`, `BRANCH-INSPECT-SLOT-ABSENT-OR-OCCUPIED@v2`, `BRANCH-INVOKE-SCOPE-AUTHORITY-OR-ENVELOPE-MISMATCH@v2`, `BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-DECODE-REFUSED@v2`, `BRANCH-INVOKE-OUTER-PRE-CUSTODY-FAULT@v2`, `BRANCH-INVOKE-LOAD-WRAPPING-KEY@v2`, `BRANCH-INVOKE-CALLER-FENCED-EXECUTION@v2`, `BRANCH-INVOKE-ADAPTER-MANAGED-STORE-ACQUIRE-OR-RESUME-REFUSAL@v2`, `BRANCH-INVOKE-ADAPTER-MANAGED-SETTLED-REPLAY@v2`, `BRANCH-INVOKE-ADAPTER-MANAGED-AMBIGUOUS-BEFORE-KEYSTORE-MUTATION@v2`, `BRANCH-INVOKE-ADAPTER-MANAGED-SLOT-REFUSAL-SETTLES-NO-EFFECT@v2`, `BRANCH-INVOKE-ADAPTER-MANAGED-COMMIT-AND-SETTLEMENT@v2`.

4. **Follow-on `revise` obligations (coupled `{call, reconcile}` first, then `port_substitute`):**
   - In coupled `{call, reconcile}`: delete `src/call/test_tracing.rs` (and `#[cfg(test)] mod test_tracing;` from `src/call/mod.rs`); remove all local subscriber/capture items from `src/reconcile/test_harness.rs`; migrate and expand tests onto `telemetry_capture::capture::arm` covering all **9** `@v2` `call` branches and all **24** `@v2` `reconcile` branches; update out-of-date `Covers:` headers; remove mutual `Coupled:` lines.
   - In `port_substitute`: add `telemetry_capture::capture::arm` assertions covering all **13** `@v2` branches + `"timing_policy.lease_duration_millis"`, and update out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/credential-store-port/src/call`, `packages/credential-store-port/src/reconcile`, `packages/credential-store-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `credential_store_port::{call,reconcile,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** None.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/saga_runner` (`credential_store_port::call`) and `packages/plan-orchestrator/src/completer` (`credential_store_port::{reconcile,port_substitute}`).
- **Unaffected sibling and other downstream folders on disk:**
  - **Built:** `packages/credential-store-port/src/{declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec,catalogue}`, `packages/plan-orchestrator/src/{error,plan_intake,declaration_graph}`.
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold` (`credential_store_port::{declaration,acceptance}` only).
- **Coupled revision set:** **Yes** — `{packages/credential-store-port/src/call, packages/credential-store-port/src/reconcile}` declare mutual backticked ``//! Coupled: `crate::reconcile` `` / ``//! Coupled: `crate::call` `` lines and revise together first; `packages/credential-store-port/src/port_substitute` sits downstream of both and revises immediately after.
