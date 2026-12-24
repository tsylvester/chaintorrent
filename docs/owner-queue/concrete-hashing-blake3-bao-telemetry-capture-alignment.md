# Align `concrete-hashing-blake3-bao/{settings,declaration,concrete}` Telemetry Capture, Doc Edges, and Dependency Map

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md`, `packages/concrete-hashing-blake3-bao/src/settings`, `packages/concrete-hashing-blake3-bao/src/declaration`, `packages/concrete-hashing-blake3-bao/src/concrete`
- **Held paths:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md`, `packages/concrete-hashing-blake3-bao/src/settings`, `packages/concrete-hashing-blake3-bao/src/declaration`, `packages/concrete-hashing-blake3-bao/src/concrete`
- **Raised from:** `packages/concrete-hashing-blake3-bao` (Story 1 `US-DEV-SELF-HOST` Ring 3a `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/cryptographic-and-process-concretes.md`)

## Discovery Finding (Verified on Disk)

- **Build manifest (`packages/concrete-hashing-blake3-bao/Cargo.toml`):** Already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]`; zero unused crate dependencies and zero local subscriber across the package. Built sibling folder `src/error` emits zero `tracing`.
- **Defects verified on disk:**
  1. `docs/planning/dependency-map/cryptographic-and-process-concretes.md` (`### Import: telemetry-capture` line 26 and Components table rows lines 71–72) omits `telemetry-capture` (`test-support`) on `concrete-hashing-blake3-bao/settings` and `concrete-hashing-blake3-bao/declaration` even though both folders emit `tracing` spans and events.
  2. `packages/concrete-hashing-blake3-bao/src/settings` (built): emits `"admit_blake3_bao_settings"` spans and `DEBUG`/`WARN` events across all 4 `admit_blake3_bao_settings` branches with zero `telemetry_capture::capture::arm` assertions, and omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. `packages/concrete-hashing-blake3-bao/src/declaration` (built): emits `"blake3_bao_declaration"` spans and `DEBUG` events with zero `telemetry_capture::capture::arm` assertions, and omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  4. `packages/concrete-hashing-blake3-bao/src/concrete` (built): omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` in `src/concrete/mod.rs` and wraps `telemetry_capture::capture::arm` in local helper `fn arm_concrete_telemetry()` in `src/concrete/test_telemetry.rs` (lines 29–34).

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/cryptographic-and-process-concretes.md`:**
  1. Line 26 (`### Import: telemetry-capture`): expand `concrete-hashing-{ct-merkle,blake3-bao}/concrete` to `concrete-hashing-ct-merkle/concrete`, `concrete-hashing-blake3-bao/{settings,declaration,concrete}`.
  2. Lines 71 and 72 (`concrete-hashing-blake3-bao/settings` and `concrete-hashing-blake3-bao/declaration` rows): append `, [telemetry-capture](#import-telemetry-capture) (\`test-support\`)` to `Depends on`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **None required.**

## Module-Documentation Updates for Built Folders (`settings`, `declaration`, `concrete`)

1. **`packages/concrete-hashing-blake3-bao/src/settings/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` `telemetry_capture::capture::arm` verification targeting `"concrete_hashing_blake3_bao::settings"` (`CR-02@v2`).
   - Version `CR-02` -> `CR-02@v2` and all 4 `admit_blake3_bao_settings` branches to `@v2`: `BRANCH-ADMIT-EMPTY-OBJECT@v2`, `BRANCH-REFUSE-NON-OBJECT-DOCUMENT@v2`, `BRANCH-REFUSE-UNEXPECTED-SETTINGS-KEYS@v2`, `BRANCH-REFUSE-BOUNDED-UNEXPECTED-KEYS@v2`.

2. **`packages/concrete-hashing-blake3-bao/src/declaration/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` `telemetry_capture::capture::arm` verification targeting `"concrete_hashing_blake3_bao::declaration"` (`CR-02@v2`).
   - Version `CR-02` -> `CR-02@v2` and `BRANCH-DECLARE-BLAKE3-BAO-MEMBER` -> `BRANCH-DECLARE-BLAKE3-BAO-MEMBER@v2`.

3. **`packages/concrete-hashing-blake3-bao/src/concrete/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify direct `telemetry_capture::capture::arm` calls without wrapping capture in a local helper harness (`CR-02@v2`).
   - Version `CR-02` -> `CR-02@v2` and the 6 telemetry-captured branches to `@v2`: `BRANCH-CONSTRUCT-BLAKE3-BAO-HASHING@v2`, `BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2`, `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-MEMBER-REFUSAL@v2`, `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-FORM-REFUSAL@v2`, `BRANCH-INVOKE-COMMIT-MERKLE-SUCCESS@v2`, `BRANCH-INVOKE-DIGEST-BYTES64-SUCCESS@v2`.

4. **Follow-on `revise` obligations (`settings` → `declaration` → `concrete`):**
   - Add `telemetry_capture::capture::arm` assertions in `src/settings/test.rs` and `src/declaration/test.rs`; delete `fn arm_concrete_telemetry()` in `src/concrete/test_telemetry.rs` in favor of direct `telemetry_capture::capture::arm(...)` calls; and synchronize out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/concrete-hashing-blake3-bao/src/{settings,declaration,concrete}`.
- **Unaffected sibling and downstream folders:** `packages/concrete-hashing-blake3-bao/src/error` (zero `tracing`), `packages/concrete-hashing-blake3-bao/fuzz/Cargo.toml`; zero workspace packages depend on `concrete-hashing-blake3-bao`.
- **Coupled revision set:** None (add no `Coupled:` line).
