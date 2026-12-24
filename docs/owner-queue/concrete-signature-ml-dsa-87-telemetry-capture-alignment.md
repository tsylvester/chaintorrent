# Align `concrete-signature-ml-dsa-87/{settings,declaration,concrete}` Telemetry Capture, Doc Edges, and Dependency Map

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md`, `packages/concrete-signature-ml-dsa-87/src/settings`, `packages/concrete-signature-ml-dsa-87/src/declaration`, `packages/concrete-signature-ml-dsa-87/src/concrete`
- **Held paths:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md`, `packages/concrete-signature-ml-dsa-87/src/settings`, `packages/concrete-signature-ml-dsa-87/src/declaration`, `packages/concrete-signature-ml-dsa-87/src/concrete`
- **Raised from:** `packages/concrete-signature-ml-dsa-87` (Story 1 `US-DEV-SELF-HOST` Ring 3a `telemetry-capture`, required-instrumentation, module-doc edges, and unused-crate-dependencies audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/cryptographic-and-process-concretes.md`)

## Discovery Finding (Verified on Disk)

- **Build manifest (`packages/concrete-signature-ml-dsa-87/Cargo.toml`):** Already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]`; zero unused crate dependencies and zero local subscriber/harness across the package. Built sibling folder `packages/concrete-signature-ml-dsa-87/src/error` emits zero `tracing` and requires zero edits.
- **Defects verified on disk:**
  1. `docs/planning/dependency-map/cryptographic-and-process-concretes.md` (`### Import: telemetry-capture` line 26 and Components table rows lines 87–88) omits `telemetry-capture` (`test-support`) on `concrete-signature-ml-dsa-87/settings` and `concrete-signature-ml-dsa-87/declaration` even though both folders emit `tracing` events.
  2. `packages/concrete-signature-ml-dsa-87/src/settings` (built): emits `DEBUG` and `WARN` events across all 3 `admit_ml_dsa_87_settings` branches with zero `telemetry_capture::capture::arm` assertions, and `src/settings/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. `packages/concrete-signature-ml-dsa-87/src/declaration` (built): emits `DEBUG` and `WARN` events across 3 branches (`from_settings`, `scope_inner_entropy_declaration`, `frame_verifying_key_commitment_preimage`) with zero `telemetry_capture::capture::arm` assertions, and `src/declaration/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  4. `packages/concrete-signature-ml-dsa-87/src/concrete` (built): already asserts all spans and events directly via `telemetry_capture::capture::arm` under `CR-03@v2`, but `src/concrete/mod.rs` omits `#![cfg_attr(test, ...)]` intra-doc cross-reference to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/cryptographic-and-process-concretes.md`:**
  1. Line 26 (`### Import: telemetry-capture`): change `concrete-signature-ml-dsa-87/concrete` to `concrete-signature-ml-dsa-87/{settings,declaration,concrete}`.
  2. Lines 87 and 88 (`concrete-signature-ml-dsa-87/settings` and `concrete-signature-ml-dsa-87/declaration` rows): append `, [telemetry-capture](#import-telemetry-capture) (\`test-support\`)` to `Depends on`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **None required.**

## Module-Documentation Updates for Built Folders (`settings`, `declaration`, `concrete`)

1. **`packages/concrete-signature-ml-dsa-87/src/settings/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` `telemetry_capture::capture::arm` verification targeting `"concrete_signature_ml_dsa_87::settings"` (`CR-03@v2`).
   - Version `CR-03` -> `CR-03@v2` and the 3 `admit_ml_dsa_87_settings` branches to `@v2`: `BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT@v2`, `BRANCH-SETTINGS-REFUSE-NON-OBJECT@v2`, `BRANCH-SETTINGS-REFUSE-EXTRA-KEYS@v2`.

2. **`packages/concrete-signature-ml-dsa-87/src/declaration/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` `telemetry_capture::capture::arm` verification targeting `"concrete_signature_ml_dsa_87::declaration"` (`CR-03@v2`).
   - Version `CR-03` -> `CR-03@v2` and the 3 telemetry-emitting branches to `@v2`: `BRANCH-DECLARATION-CONSTRUCT-AND-FAMILY-PROJECTION@v2`, `BRANCH-SCOPE-INNER-ENTROPY-EXCEEDS-BOUNDS@v2`, `BRANCH-COMMITMENT-PREIMAGE-LENGTH-REFUSED@v2`.

3. **`packages/concrete-signature-ml-dsa-87/src/concrete/mod.rs` (doc-edge-only; zero tag bump or `revise` needed):**
   - Directly after the existing `#![cfg_attr(any(test, feature = "test-support"), ...)]` attribute, add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.

4. **Follow-on `revise` obligations (`settings` → `declaration`; zero `revise` on `concrete`):**
   - Add `telemetry_capture::capture::arm` assertions in `src/settings/test.rs` (all 3 `@v2` branches) and `src/declaration/test*.rs` (all 3 `@v2` branches), and synchronize out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/concrete-signature-ml-dsa-87/src/{settings,declaration,concrete}`.
- **Unaffected sibling and downstream folders:** `packages/concrete-signature-ml-dsa-87/src/error` (zero `tracing`), `packages/concrete-signature-ml-dsa-87/fuzz/Cargo.toml`; zero workspace packages depend on `concrete-signature-ml-dsa-87`.
- **Coupled revision set:** None (add no `Coupled:` line).
