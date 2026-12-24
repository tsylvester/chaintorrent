# Add `#[cfg_attr(test, ...)]` `telemetry_capture::capture` Cross-Reference to `adapter-clock-os/adapter`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/adapter-clock-os/src/adapter`
- **Held paths:** `packages/adapter-clock-os/src/adapter`
- **Raised from:** `packages/adapter-clock-os` (Story 1 `US-DEV-SELF-HOST` Ring 3a adapter `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/process-and-custody-adapters.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-adapters.md` (`### Import: telemetry-capture`, line 22, and Components table row for `adapter-clock-os/adapter`, line 57) already declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-clock-os/adapter`. All 4 folders of `packages/adapter-clock-os` are **built** on disk (`settings`, `declaration`, and `error` emit zero `tracing`).
- **Verified compliant items:** `packages/adapter-clock-os/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]` and has zero unused crate dependencies. `packages/adapter-clock-os/src/adapter/test_telemetry.rs` already asserts spans, outcome events, setting-named `"call_deadline_millis"` events, and `XA-10` retry-wait events directly through `telemetry_capture::capture::arm` with zero local subscriber/harness/lock/warm-up.
- **Defect verified in `packages/adapter-clock-os`:**
  1. `packages/adapter-clock-os/src/adapter/mod.rs` line 44 references `telemetry_capture::capture` only in plain backticks (`//! - `telemetry_capture::capture` (`#[cfg(test)]` via `telemetry-capture` `[dev-dependencies]` with `features = ["test-support"]`)`), omitting the rustdoc cross-reference `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]` required by `docs/agents/standards/structure/workplan-structure/edges.md`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-clock-os/Cargo.toml`, `packages/adapter-clock-os/fuzz/Cargo.toml`, and `packages/adapter-clock-os/src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folder `packages/adapter-clock-os/src/adapter`

Apply to `packages/adapter-clock-os/src/adapter/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Replace line 44 (`//! - `telemetry_capture::capture` (`#[cfg(test)]` via `telemetry-capture` `[dev-dependencies]` with `features = ["test-support"]`)`) directly below the `#[cfg_attr(any(test, feature = "test-support"), doc = "- [`clock_port::port_substitute`]")]` attribute (lines 40–43) with:
   ```rust
   #![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]
   ```
2. **Tags (`Requirements:` and branch contracts):** Leave `XA-06`, `XA-10`, and all branch contract tags unchanged (cross-reference-only fix; no `revise` needed because `src/adapter/test_telemetry.rs` already proves all required instrumentation directly via `telemetry_capture::capture::arm`).

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/adapter-clock-os/src/adapter`.
- **Unaffected sibling & downstream folders:** Built sibling folders `packages/adapter-clock-os/src/{settings,declaration,error}` emit zero `tracing` and do not reference `crate::adapter`. Zero downstream workspace packages on disk depend on or cross-reference `adapter-clock-os`.
- **Coupled revision set:** None (add no `Coupled:` line).
