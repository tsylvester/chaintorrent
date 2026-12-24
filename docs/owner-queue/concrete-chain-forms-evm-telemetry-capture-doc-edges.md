# Align `concrete-chain-forms-evm/{settings,declaration,concrete}` Telemetry Capture Doc Edges and Dependency Map

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/signature-and-chain-forms-concretes.md`, `packages/concrete-chain-forms-evm/src/settings`, `packages/concrete-chain-forms-evm/src/declaration`, `packages/concrete-chain-forms-evm/src/concrete`
- **Held paths:** `docs/planning/dependency-map/signature-and-chain-forms-concretes.md`, `packages/concrete-chain-forms-evm/src/settings`, `packages/concrete-chain-forms-evm/src/declaration`, `packages/concrete-chain-forms-evm/src/concrete`
- **Raised from:** `packages/concrete-chain-forms-evm` (Story 1 `US-DEV-SELF-HOST` Ring 3a `telemetry-capture` and module-doc edges audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/signature-and-chain-forms-concretes.md`)

## Discovery Finding (Verified on Disk)

- **Build manifest and tests:** `packages/concrete-chain-forms-evm/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]` with zero unused crate dependencies, and `settings/`, `declaration/`, and `concrete/` tests already assert spans and events directly via `telemetry_capture::capture::arm`. Built sibling folder `src/error` emits zero `tracing`.
- **Defects verified on disk (doc-edge-only and dependency-map row):**
  1. `docs/planning/dependency-map/signature-and-chain-forms-concretes.md` (`### Import: telemetry-capture` line 26 and `concrete-chain-forms-evm/declaration` row line 75) omits `telemetry-capture` (`test-support`) on `concrete-chain-forms-evm/declaration` even though `src/declaration/test_resolve_entrypoint.rs` calls `telemetry_capture::capture::arm`.
  2. `packages/concrete-chain-forms-evm/src/{settings,declaration,concrete}/mod.rs` omit `#![cfg_attr(test, ...)]` intra-doc cross-reference to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/signature-and-chain-forms-concretes.md`:**
  1. Line 26 (`### Import: telemetry-capture`): change `concrete-chain-forms-evm/{settings,concrete}` to `concrete-chain-forms-evm/{settings,declaration,concrete}`.
  2. Line 75 (`concrete-chain-forms-evm/declaration` row): append `, [telemetry-capture](#import-telemetry-capture) (\`test-support\`)` to `Depends on`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **None required.**

## Module-Documentation Updates for Built Folders (`settings`, `declaration`, `concrete`)

All three edits are doc-edge-only additions (zero test code changes, zero `@v2` tag bumps, zero `revise` runs needed):

1. **`packages/concrete-chain-forms-evm/src/settings/mod.rs`:** Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` immediately after the opening module doc paragraph.
2. **`packages/concrete-chain-forms-evm/src/declaration/mod.rs`:** Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` immediately after the opening module doc paragraph.
3. **`packages/concrete-chain-forms-evm/src/concrete/mod.rs`:** Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]` immediately after the opening module doc paragraph.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/concrete-chain-forms-evm/src/{settings,declaration,concrete}`.
- **Unaffected sibling and downstream folders:** `packages/concrete-chain-forms-evm/src/error` (zero `tracing`), `packages/concrete-chain-forms-evm/fuzz/Cargo.toml`, and `[dev-dependencies]` consumer `packages/concrete-proof-schnorr-bls12-381-arkworks`.
- **Coupled revision set:** None (add no `Coupled:` line).
