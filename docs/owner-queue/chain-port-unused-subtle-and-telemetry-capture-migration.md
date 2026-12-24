# Remove Unused `subtle` Dependency and Migrate `chain-port/{call,quorum_view,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/chain-port/src/call`, `packages/chain-port/src/quorum_view`, `packages/chain-port/src/port_substitute`
- **Held paths:** `packages/chain-port/src/call`, `packages/chain-port/src/quorum_view`, `packages/chain-port/src/port_substitute`
- **Raised from:** `packages/chain-port` (Story 1 `US-DEV-SELF-HOST` `-D unused-crate-dependencies` and `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/ledger-and-swarm-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/ledger-and-swarm-ports.md` (`### Import: telemetry-capture`, Components table) explicitly imports `telemetry-capture` (`dev-dependencies` / `test-support` only) for `chain-port/call`, `chain-port/quorum_view`, and `chain-port/port_substitute`, assigns `XA-06` to those three folders (`RO-04`, `RO-05`, `XA-07` belong to `telemetry-capture` per `docs/planning/technical-requirements.md` line 64), and declares zero `subtle` dependency on `chain-port`.
- **Defects verified on disk in `packages/chain-port`:**
  1. **Unused `subtle` crate dependency:** `packages/chain-port/Cargo.toml` declares `"dep:subtle"` in `[features].test-support`, `subtle = { workspace = true, optional = true }` in `[dependencies]`, and `subtle.workspace = true` in `[dev-dependencies]`, while zero files in `packages/chain-port/src/` or `packages/chain-port/fuzz/` reference `subtle` (constant-time equality in `src/error/single_use_and_proofs.rs` delegates to `SingleUseWrapper` via `boundary-wrappers/test-support`), failing `-D unused-crate-dependencies`.
  2. **Missing `telemetry-capture` in `[dev-dependencies]` and local `tracing::Subscriber` harnesses:** `packages/chain-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`. Both `packages/chain-port/src/call/test_telemetry_harness.rs` and `packages/chain-port/src/quorum_view/test_telemetry_harness.rs` define local `IdleSubscriber` and `CaptureSubscriber` (`impl Subscriber`), call `tracing::subscriber::set_global_default(IdleSubscriber)`, `with_default`, and `TELEMETRY_LOCK`, while `packages/chain-port/src/port_substitute` emits `CHAIN_PORT_SUBSTITUTE_SPAN_TARGET` (`port_impl.rs`, `port_impl_pre_fold.rs`) with zero `telemetry_capture::capture::arm` assertions, and all three `mod.rs` files omit the `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  - Built sibling folders `packages/chain-port/src/{ledger_views,declaration,error,port,acceptance}` emit zero `tracing` spans/events and require zero edits (`chain-port` has no `reconcile` folder because `performs_irreversible_effect == false`).

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/chain-port/Cargo.toml`:**
  1. Remove `"dep:subtle",` from `[features].test-support`, `subtle = { workspace = true, optional = true }` from `[dependencies]`, and `subtle.workspace = true` from `[dev-dependencies]`.
  2. Add `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` strictly under `[dev-dependencies]`.
  - Leave `packages/chain-port/src/lib.rs` and `packages/chain-port/fuzz/Cargo.toml` unchanged.

## Module-Documentation Updates for Built Folders (`call`, `quorum_view`, `port_substitute`)

1. **`packages/chain-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under the `CHAIN_CALL_SPAN_TARGET` instrumentation bullet, specify `#[cfg(test)]` capture exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, and zero capture-serialization locks (`XA-06@v2`).
   - Version `XA-06` -> `XA-06@v2` (leaving `LC-01`..`LC-13`, `FF-04`, `CD-04`, `LI-01`, `R10`, `BS20`, `BS36` unversioned).
   - Add `//! Coupled: `crate::quorum_view`, `crate::port_substitute`` (backticked inline code so default-feature `cargo doc --no-deps --document-private-items` stays clean while `src/lib.rs` gates `port_substitute` behind `#[cfg(any(test, feature = "test-support"))]`).
   - Version the 3 telemetry-captured branches to `@v2` (`BRANCH-CALL-UNSELECTED-CHAIN-OR-ENDPOINT@v2`, `BRANCH-CALL-ADAPTER-ERROR-SURFACED-INTACT@v2`, `BRANCH-CALL-SETTLEMENT-REFERENCE-AND-INSPECT-SUCCESS@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

2. **`packages/chain-port/src/quorum_view/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under the `CHAIN_QUORUM_VIEW_SPAN_TARGET` instrumentation bullet, specify `#[cfg(test)]` capture exclusively via `telemetry_capture::capture::arm` (`XA-06@v2`).
   - Version `XA-06` -> `XA-06@v2` (leaving `BS36` unversioned).
   - Add `//! Coupled: `crate::call`, `crate::port_substitute``.
   - Version the 2 telemetry-captured branches to `@v2` (`BRANCH-QUORUM-REQUEST-INVARIANT-OR-CLOCK-PLAN-REFUSAL@v2`, `BRANCH-QUORUM-AGREEMENT-AND-FRESHNESS-VERIFIED-SUCCESS@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

3. **`packages/chain-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under the `CHAIN_PORT_SUBSTITUTE_SPAN_TARGET` instrumentation bullet, specify `#[cfg(test)]` capture exclusively via `telemetry_capture::capture::arm` (`XA-06@v2`).
   - Version `XA-06` -> `XA-06@v2` (leaving `EC-08` unversioned).
   - Add `//! Coupled: `crate::call`, `crate::quorum_view``.
   - Version the 2 telemetry-captured branches to `@v2` (`BRANCH-PORT-PRE-FOLD-DECLARATION-SUCCESS@v2`, `BRANCH-PORT-POST-ADMISSION-TRANSPORT-OR-QUORUM-FAULT@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

4. **Follow-on coupled `revise` obligations (`{call, port_substitute, quorum_view}`):**
   - Delete `call/test_telemetry_harness.rs` and `quorum_view/test_telemetry_harness.rs` (and their `#[cfg(test)] mod test_telemetry_harness;` declarations), migrate `call` and `quorum_view` telemetry tests onto `telemetry_capture::capture::arm`, add `telemetry_capture::capture::arm` assertions in `port_substitute` covering `CHAIN_PORT_SUBSTITUTE_SPAN_TARGET` on both `@v2` branches, update all out-of-date `Covers:` headers across `call/`, `quorum_view/`, and `port_substitute/` unit tests and doctests to `XA-06@v2` and the `@v2` branch tags, and remove the `Coupled:` lines from all three `mod.rs` files.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/chain-port/src/call`, `packages/chain-port/src/port_substitute`, `packages/chain-port/src/quorum_view`.
- **Unaffected sibling and downstream folders:**
  - **Built:** `packages/chain-port/src/{ledger_views,declaration,error,port,acceptance}`, `packages/settings-catalogue/src/{declaration,error,admission,document_codec}`, `packages/plan-orchestrator/src/{error,plan_intake}`.
  - **Plan-only / in-flight:** `packages/settings-catalogue/src/catalogue`, `packages/plan-orchestrator/src/{declaration_graph,fold,saga_runner,completer}`.
- **Coupled revision set:** **Yes — `{packages/chain-port/src/call, packages/chain-port/src/port_substitute, packages/chain-port/src/quorum_view}`** (both `call` and `quorum_view` currently call `set_global_default(IdleSubscriber)` in the shared `chain-port` unit-test binary, and `port_substitute` sits topologically between `call` and `quorum_view`).
