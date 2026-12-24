# Migrate `package-host-port/{acceptance,call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/package-host-port/src/acceptance`, `packages/package-host-port/src/call`, `packages/package-host-port/src/port_substitute`
- **Held paths:** `packages/package-host-port/src/acceptance`, `packages/package-host-port/src/call`, `packages/package-host-port/src/port_substitute`
- **Raised from:** `packages/package-host-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/cas-package-and-ingest-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/cas-package-and-ingest-ports.md` (`### Import: telemetry-capture`, lines 19–21 with `Consumed by` on line 21, and source-unit rows at lines 43–45) already declares `telemetry-capture` (`test-support`) on `package-host-port/acceptance`, `package-host-port/call`, and `package-host-port/port_substitute`. All 6 folders of `packages/package-host-port` are **built** on disk (`declaration`, `error`, and `port` emit zero `tracing` and require zero edits), and `packages/package-host-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/package-host-port`:**
  1. `packages/package-host-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **Shared test-binary subscriber conflict across `acceptance`, `call`, and `port_substitute`:** All three built folders (`src/acceptance/test_telemetry_harness.rs`, `src/call/test_telemetry.rs`, and `src/port_substitute/test_harness.rs`) define local `IdleInterestSubscriber` + `RecordingSubscriber` implementations, call `tracing::subscriber::set_global_default(IdleInterestSubscriber)` (discarding `Err` with `let _ = ...`) and `tracing::subscriber::with_default(...)`, wrap capture in local `capture_telemetry` harnesses, and omit `#![cfg_attr(test, ...)]` cross-references to `[`telemetry_capture::capture`]`. Because all three folders compile into the same `package-host-port` unit-test binary and each currently installs a non-`telemetry-capture` global subscriber via `set_global_default`, migrating only one folder while leaving `set_global_default(IdleInterestSubscriber)` in the others would panic `telemetry_capture::capture::arm` when a sibling test runs first in the shared test binary. Therefore, `acceptance`, `call`, and `port_substitute` **form a coupled revision set** (`//! Coupled:`) so all three local `set_global_default` subscribers are removed together in one coupled `revise` pass.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/package-host-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`acceptance`, `call`, `port_substitute`)

1. **`packages/package-host-port/src/acceptance/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call`, `crate::port_substitute` `` (removed by coupled `revise` once all three local subscribers are deleted).
   - Specify `#[cfg(test)]` verification of `"package_host_port.accept_package_host"` spans and `"package_host_forms_accepted"` / `"package_host_forms_refused"` events exclusively via `telemetry_capture::capture::arm` (target `"package_host_port::acceptance"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `IC-05@v2`, `XA-01@v2`, `PR-01@v2`, `PR-02@v2`, `PR-09@v2`.
   - Version all 15 instrumented `accept_package_host` branches to `@v2`: `BRANCH-REFUSE-NAMESPACE-BINDING-MISMATCH@v2`, `BRANCH-REFUSE-INNER-COLLABORATOR-SET-MISMATCH@v2`, `BRANCH-REFUSE-SINGLE-USE-OR-SECRET-SLOT-BINDING@v2`, `BRANCH-REFUSE-DISALLOWED-IDEMPOTENCY-KEY-SCOPE@v2`, `BRANCH-REFUSE-PRE-PARSE-CEILING-OUTSIDE-DECLARATION-RANGE@v2`, `BRANCH-REFUSE-PLAINTEXT-COMMITMENT-POLICY-VIOLATION@v2`, `BRANCH-REFUSE-UNADMITTED-EVIDENCE-POLICY@v2`, `BRANCH-REFUSE-INVALID-INPUT-SLOT-DIRECTION@v2`, `BRANCH-REFUSE-LOOPBACK-CEILING-MISMATCH@v2`, `BRANCH-REFUSE-SLOT-COMMITMENT-SCHEME-MISMATCH@v2`, `BRANCH-REFUSE-SLOT-EVIDENCE-POLICY-MISMATCH@v2`, `BRANCH-REFUSE-PACKUMENT-AVAILABILITY-MISMATCH@v2`, `BRANCH-ACCEPT-SERVE-LOOPBACK-REQUEST@v2`, `BRANCH-ACCEPT-RESOLVE-CLIENT-EVIDENCE-ALIAS@v2`, `BRANCH-ACCEPT-SYNTHESIZE-PORTABLE-PACKUMENT@v2`.

2. **`packages/package-host-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::acceptance`, `crate::port_substitute` `` (removed by coupled `revise`).
   - Specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` (target `"package_host_port::call"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `XA-01@v2`, `PR-01@v2`, `PR-02@v2`, `PR-09@v2`.
   - Version all 8 instrumented `call_package_host` branches to `@v2`: `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-ZERO-OBSERVED-TIMESTAMP-REFUSAL@v2`, `BRANCH-CALL-LEAST-AUTHORITY-SINGLE-USE-OR-SCOPE-REFUSAL@v2`, `BRANCH-CALL-PRE-DECODE-POLICY-OR-CEILING-REFUSAL@v2`, `BRANCH-CALL-INPUT-RECEIPT-FORM-REFUSAL@v2`, `BRANCH-CALL-MEMBER-ERROR-PROPAGATED-INTACT@v2`, `BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSAL@v2`, `BRANCH-CALL-DISPATCH-AND-OUTPUT-VERIFIED-SUCCESS@v2`.

3. **`packages/package-host-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::acceptance`, `crate::call` `` (removed by coupled `revise`).
   - Specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` (target `"package_host_port::port_substitute"`, bounded `max_records`, zero local subscriber or harness).
   - Version `Requirements:` tags `XA-01@v2`, `PR-01@v2`, `PR-02@v2`, `PR-09@v2`.
   - Version all 14 instrumented `IPackageHostPort::invoke` (8) and `run_package_host_port_contract` (6) branches to `@v2`: `BRANCH-SUBSTITUTE-INVOKE-OUTER-EDGE-REFUSAL@v2`, `BRANCH-SUBSTITUTE-INVOKE-ADMISSION-REFUSAL@v2`, `BRANCH-SUBSTITUTE-INVOKE-LOOPBACK-READINESS-PACKUMENT-OR-TARBALL@v2`, `BRANCH-SUBSTITUTE-INVOKE-LOOPBACK-REFUSAL@v2`, `BRANCH-SUBSTITUTE-INVOKE-ALIAS-RESOLVED-OR-ABSENT@v2`, `BRANCH-SUBSTITUTE-INVOKE-ALIAS-COMPETING-OR-DECODE-REFUSAL@v2`, `BRANCH-SUBSTITUTE-INVOKE-PACKUMENT-SYNTHESIZED@v2`, `BRANCH-SUBSTITUTE-INVOKE-PACKUMENT-REFUSAL@v2`, `BRANCH-PORT-CONTRACT-UNREGISTERED-OR-CALL-CONTRACT-VIOLATION@v2`, `BRANCH-PORT-CONTRACT-LOOPBACK-OR-UNREGISTERED-VIOLATION@v2`, `BRANCH-PORT-CONTRACT-ALIAS-ORDER-OR-COMPETING-ROOTS-VIOLATION@v2`, `BRANCH-PORT-CONTRACT-PACKUMENT-PORTABILITY-VIOLATION@v2`, `BRANCH-PORT-CONTRACT-DIRECT-PORT-AUTHORITY-OR-RECOVERY-VIOLATION@v2`, `BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED@v2`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/package-host-port/src/acceptance`, `packages/package-host-port/src/call`, `packages/package-host-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `package_host_port::{acceptance,call,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** **None** — zero built downstream folders on disk cross-reference `package_host_port::{acceptance,call,port_substitute}` (`packages/ingest-port/src/{declaration,acceptance,port_substitute}`, `packages/settings-catalogue/src/{declaration,admission}`, and `packages/plan-orchestrator/src/{plan_intake,declaration_graph}` reference `package_host_port::declaration` only, `packages/settings-catalogue/src/catalogue` does not cross-reference `package-host-port`, and `packages/install-stage-port` does not depend on `package-host-port`).
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/fold` (cross-references `package_host_port::acceptance`) and `packages/plan-orchestrator/src/saga_runner` (cross-references `package_host_port::acceptance` and `package_host_port::call`).
- **Unaffected sibling folders:** `packages/package-host-port/src/{declaration,error,port}`.
- **Coupled revision set:** **Yes** — `packages/package-host-port/src/acceptance`, `packages/package-host-port/src/call`, and `packages/package-host-port/src/port_substitute` must declare mutual backticked ``//! Coupled: `` lines (backticked so default-feature `cargo doc` does not fail resolving `#[cfg(any(test, feature = "test-support"))]` `port_substitute`) and revise together so all three `set_global_default(IdleInterestSubscriber)` installations in the shared `package-host-port` unit-test binary are removed atomically.
