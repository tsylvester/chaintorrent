# Migrate `wallet-port/{acceptance,call,port_substitute}` Tests to `telemetry-capture/capture` and Add `wallet-port/acceptance` Edge

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/wallet-port/src/acceptance`, `packages/wallet-port/src/call`, `packages/wallet-port/src/port_substitute`, `docs/planning/dependency-map/custody-and-identity-ports.md`, `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md`
- **Held paths:** `packages/wallet-port/src/acceptance`, `packages/wallet-port/src/call`, `packages/wallet-port/src/port_substitute`, `docs/planning/dependency-map/custody-and-identity-ports.md`, `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md`
- **Raised from:** `packages/wallet-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/custody-and-identity-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/custody-and-identity-ports.md` already declares `telemetry-capture` (`test-support`) on `wallet-port/call` and `wallet-port/port_substitute`, and omits `wallet-port/acceptance` even though `packages/wallet-port/src/acceptance/evaluate.rs` emits `"wallet_port.accept_wallet_forms"` spans and `"wallet_forms_accepted"` / `"wallet_forms_refused"` events across all 13 `accept_wallet_forms` branches. All 6 folders of `packages/wallet-port` (`declaration`, `error`, `port`, `acceptance`, `call`, `port_substitute`) are **built** on disk (the first 3 emit zero `tracing`), and `packages/wallet-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/wallet-port`:**
  1. `docs/planning/dependency-map/custody-and-identity-ports.md` omits `wallet-port/acceptance` from `### Import: telemetry-capture` and `wallet-port/acceptance`'s `Depends on` row, and `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md` line 18 enumerates only `package-host-port/acceptance` among `acceptance` folders declaring `telemetry-capture` (omitting `wallet-port/acceptance`; `docs/planning/milestones/host-cas-custody-settlement-and-application-stage-family-ports.md` does not enumerate `acceptance` folders for `telemetry-capture` and requires no edit).
  2. `packages/wallet-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  3. **`packages/wallet-port/src/acceptance` (built):** Emits `"wallet_port.accept_wallet_forms"` spans and `"wallet_forms_accepted"` / `"wallet_forms_refused"` events across all 13 branches with zero `telemetry_capture::capture::arm` assertions, and `acceptance/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  4. **`packages/wallet-port/src/call` (built):** `src/call/test_telemetry.rs` defines local `IdleInterestSubscriber` + `RecordingSubscriber`, calls `set_global_default` / `with_default`, asserts telemetry on only 4 of the 7 `call_wallet` branches, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`. Because `acceptance` is upstream of `call` in the folder DAG and `call/test_telemetry.rs` installs `set_global_default(IdleInterestSubscriber)` in the shared `wallet-port` unit-test binary, `{wallet_port::acceptance, wallet_port::call}` form a coupled revision set.
  5. **`packages/wallet-port/src/port_substitute` (built):** Emits `"wallet_port.substitute.invoke"` spans, outcome events, and setting-named events (`"signing_deadline_millis"`, `"max_rpc_response_bytes"`) across all 8 `IWalletPort::invoke` branches with zero `telemetry_capture::capture::arm` assertions, and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/custody-and-identity-ports.md`:**
  1. Under `### Import: telemetry-capture`, add `wallet-port/acceptance` to `Consumed by (dev-dependencies / test-support only):` (`wallet-port/{acceptance,call,port_substitute}`).
  2. In the `Components` table row for `wallet-port/acceptance`, append `, [telemetry-capture](#import-telemetry-capture) (`test-support`)` to `Depends on`.
- **`docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md`:**
  1. On line 18 (under `**Shared telemetry-capture test-support dependency**`), update the explicit enumeration from `package-host-port/acceptance` to `{package-host,wallet}-port/acceptance` so it stays consistent with `docs/planning/dependency-map/custody-and-identity-ports.md`.
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/wallet-port/Cargo.toml`:** Add under `[dev-dependencies]` (leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`acceptance`, `call`, `port_substitute`)

1. **`packages/wallet-port/src/acceptance/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::call` `` (removed by coupled `revise`).
   - Specify `#[cfg(test)]` verification of `"wallet_port.accept_wallet_forms"` spans and outcome events exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags `IC-05@v2`, `IW-07@v2`, `BS32@v2`.
   - Version all 13 `accept_wallet_forms` branches to `@v2`: `BRANCH-EXECUTION-SCOPE-REFUSED@v2`, `BRANCH-MEMBER-NAMESPACE-OR-SESSION-MEMBER-REFUSED@v2`, `BRANCH-OPERATION-UNACCEPTED-OR-INPUT-MISMATCH@v2`, `BRANCH-HOLDER-ACCESS-SCOPE-OR-CALL-BOUNDS-EXCEEDED@v2`, `BRANCH-SESSION-SLOT-FORM-REFUSED@v2`, `BRANCH-SIGNING-REQUEST-SLOT-FORM-REFUSED@v2`, `BRANCH-SIGNING-SCHEME-OR-COMMITMENT-SLOT-REFUSED@v2`, `BRANCH-PQ-ROTATION-ANCHOR-SLOT-REFUSED@v2`, `BRANCH-PRESENCE-TICKET-ISOLATION-OR-POLICY-REFUSED@v2`, `BRANCH-SESSION-AUTH-SECRET-ISOLATION-OR-POLICY-REFUSED@v2`, `BRANCH-DECLARATION-RELATIONS-OR-INHERITANCE-INCOMPLETE@v2`, `BRANCH-ACCEPT-INSPECT-ACTIVE-SESSION@v2`, `BRANCH-ACCEPT-SIGN-EXPLICIT-NONCE-INTENT@v2`.

2. **`packages/wallet-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Add ``//! Coupled: `crate::acceptance` `` (removed by coupled `revise`).
   - Specify `#[cfg(test)]` verification of `"wallet_port.call_wallet"` spans and outcome events exclusively via `telemetry_capture::capture::arm` with zero local subscriber or harness.
   - Version `Requirements:` tags `IW-07@v3`, `BS32@v3`.
   - Version all 7 `call_wallet` branches to `@v2`: `BRANCH-UNSELECTED-MEMBER@v2`, `BRANCH-MEMBER-DECLARATION-KEY-MISMATCH@v2`, `BRANCH-PRE-DISPATCH-SECRET-ISOLATION-REFUSED@v2`, `BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSED@v2`, `BRANCH-PORT-INVOKE-ERROR-PROPAGATED@v2`, `BRANCH-POST-PORT-OUTPUT-CONFORMANCE-REFUSED@v2`, `BRANCH-CALL-SUCCESS@v2`.

3. **`packages/wallet-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification of `"wallet_port.substitute.invoke"` spans, outcome events, and setting-named events (`"signing_deadline_millis"`, `"max_rpc_response_bytes"`) exclusively via `telemetry_capture::capture::arm`.
   - Version `Requirements:` tags `IW-07@v2`, `BS32@v2`.
   - Version all 8 `IWalletPort::invoke` branches to `@v2`: `BRANCH-SUBSTITUTE-INVOKE-ISOLATION-OR-ACCEPTANCE-REFUSED@v2`, `BRANCH-SUBSTITUTE-INVOKE-RECEIPT-DECODE-OR-CROSS-SLOT-REFUSED@v2`, `BRANCH-SUBSTITUTE-INVOKE-PRE-EFFECT-TRANSPORT-OR-DEADLINE-FAULT@v2`, `BRANCH-SUBSTITUTE-INVOKE-RPC-RESPONSE-CEILING-EXCEEDED@v2`, `BRANCH-SUBSTITUTE-INVOKE-USER-PROMPT-REJECTED@v2`, `BRANCH-SUBSTITUTE-INVOKE-ACTIVE-SESSION-CHAIN-OR-ACCOUNT-MISMATCH@v2`, `BRANCH-SUBSTITUTE-INVOKE-INSPECT-ACTIVE-SESSION-SUCCESS@v2`, `BRANCH-SUBSTITUTE-INVOKE-SIGN-EXPLICIT-NONCE-INTENT-SUCCESS@v2`.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/wallet-port/src/acceptance`, `packages/wallet-port/src/call`, `packages/wallet-port/src/port_substitute`.
- **Existing downstream folders on disk cross-referencing `wallet_port::{acceptance,call,port_substitute}` (unaffected; `[dev-dependencies]` / `#[cfg(test)]` only, zero public API or production-dependency change):**
  - **Built:** None (`packages/plan-orchestrator/src/declaration_graph` cross-references `wallet_port::declaration` only).
  - **Plan-only on `HEAD`:** `packages/plan-orchestrator/src/{fold,saga_runner}`.
- **Unaffected sibling folders:** `packages/wallet-port/src/{declaration,error,port}`.
- **Coupled revision set:** **Yes** — `{packages/wallet-port/src/acceptance, packages/wallet-port/src/call}` declare mutual backticked ``//! Coupled: `crate::call` `` / ``//! Coupled: `crate::acceptance` `` lines and revise together first; `packages/wallet-port/src/port_substitute` sits downstream of both and revises immediately after.
