# Complete `settings-catalogue/{admission,document_codec}` `telemetry-capture/capture` Cross-References, Coverage, and Dependency-Map Edge

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/document_codec`, `docs/planning/dependency-map/workflows-and-composition.md`
- **Held paths:** `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/document_codec`, `docs/planning/dependency-map/workflows-and-composition.md`
- **Raised from:** `packages/settings-catalogue` (Story 1 `US-DEV-SELF-HOST` Ring 2b `telemetry-capture` compliance audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/workflows-and-composition.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources and manifest status:**
  - `packages/settings-catalogue/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]`.
  - Built sibling folders `packages/settings-catalogue/src/declaration` and `packages/settings-catalogue/src/error` emit zero `tracing` spans/events and have zero defects (`packages/settings-catalogue/src/catalogue` is also built on disk).
  - Neither `admission` nor `document_codec` defines any local `tracing::Subscriber`, calls `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, or uses any warm-up loop or capture-serialization lock; both already import `telemetry_capture::capture::{ArmCaptureParams, arm}` in tests.
- **Defects verified across `packages/settings-catalogue/src/{admission,document_codec}` and `docs/planning/dependency-map/workflows-and-composition.md`:**
  1. **Missing `telemetry-capture` edge on `settings-catalogue/admission` in `docs/planning/dependency-map/workflows-and-composition.md`:** `packages/settings-catalogue/src/admission/admit_mutation.rs` emits `"admit_settings_mutation"` spans and `"settings_admission_refused"` / `"settings_admission_succeeded"` events, and `src/admission/{test_admit_mutation,test_admit_invariants_and_success}.rs` import `telemetry_capture::capture::arm`, yet `docs/planning/dependency-map/workflows-and-composition.md` omits `settings-catalogue/admission` from `### Import: telemetry-capture` (line 21) and `#### settings-catalogue/admission ownership` (line 201).
  2. **`packages/settings-catalogue/src/admission` (built):** `src/admission/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` and omits `telemetry_capture::capture::arm` assertions on **13** of the 16 `BRANCH-ADMIT-*` branches of `admit_settings_mutation`.
  3. **`packages/settings-catalogue/src/document_codec` (built):** `src/document_codec/mod.rs` mentions `telemetry-capture` only in prose (line 10), omitting `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`, and omits `telemetry_capture::capture::arm` assertions on **7** of the 12 `BRANCH-IMPORT-*` branches of `import_settings_document`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/workflows-and-composition.md`:**
  1. Under `### Import: telemetry-capture` (line 21), update `settings-catalogue/{document_codec,catalogue}` to `settings-catalogue/{admission,document_codec,catalogue}`.
  2. Under `#### settings-catalogue/admission ownership` (line 201, `- Local & upstream imports:`), append `, and [telemetry-capture](#import-telemetry-capture) (\`test-support\`)`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **None required.**

## Module-Documentation Updates for Built Folders (`admission`, `document_codec`)

1. **`packages/settings-catalogue/src/admission/mod.rs`:**
   - Directly after the `Cross-referenced local and upstream folders:` bullet list (line 8), add `#![cfg_attr(test, doc = "- Test-only telemetry capture (`[dev-dependencies]`, `features = [\"test-support\"]`): [`telemetry_capture::capture`].")]`.
   - Specify `#[cfg(test)]` verification of `"admit_settings_mutation"` spans and outcome events exclusively via `telemetry_capture::capture::arm` targeting `"settings_catalogue::admission"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up (`ST-03@v2`).
   - Version `Requirements:` tag `ST-03` -> `ST-03@v2`.
   - Version the **13** uncaptured `admit_settings_mutation` branches to `@v2`: `BRANCH-ADMIT-PROTOCOL-FIXED-OVERRIDE-REFUSED@v2`, `BRANCH-ADMIT-FORBIDDEN-SETTING-REFUSED@v2`, `BRANCH-ADMIT-SECRET-MATERIAL-REFUSED@v2`, `BRANCH-ADMIT-RESERVED-ACCOUNT-LINK-REFUSED@v2`, `BRANCH-ADMIT-IMMUTABLE-INFORMATIONAL-REFUSED@v2`, `BRANCH-ADMIT-CONTROL-PRINCIPAL-REQUIRED@v2`, `BRANCH-ADMIT-LOCAL-PRESENCE-REQUIRED@v2`, `BRANCH-ADMIT-ROOT-DEVICE-ONLY-REFUSED@v2`, `BRANCH-ADMIT-VALUE-DOMAIN-MISMATCH-REFUSED@v2`, `BRANCH-ADMIT-LOOSER-SETTLEMENT-TIER-REFUSED@v2`, `BRANCH-ADMIT-EMPTY-MEMBER-SET-REFUSED@v2`, `BRANCH-ADMIT-INCOMPATIBLE-COMPOSITION-POLICY-REFUSED@v2`, `BRANCH-ADMIT-CACHE-ONLY-MODE-CONFLICT-REFUSED@v2`.

2. **`packages/settings-catalogue/src/document_codec/mod.rs`:**
   - Directly after the `Cross-referenced local and upstream folders:` bullet list (line 5), add `#![cfg_attr(test, doc = "- Test-only telemetry capture (`[dev-dependencies]`, `features = [\"test-support\"]`): [`telemetry_capture::capture`].")]`.
   - Version `Requirements:` tag `ST-03` -> `ST-03@v2`.
   - Version the **7** uncaptured `import_settings_document` refusal branches to `@v2`: `BRANCH-IMPORT-ENVELOPE-UNEXPECTED-KEY-REFUSED@v2`, `BRANCH-IMPORT-SCHEMA-VERSION-INVALID-OR-UNSUPPORTED@v2`, `BRANCH-IMPORT-METADATA-KIND-OR-TIMESTAMP-REFUSED@v2`, `BRANCH-IMPORT-SECRET-SCAN-OR-DEPTH-REFUSED@v2`, `BRANCH-IMPORT-ENTRIES-ARRAY-OR-ENTRY-SHAPE-REFUSED@v2`, `BRANCH-IMPORT-ENTRY-KEY-REFUSED@v2`, `BRANCH-IMPORT-ENTRY-VALUE-NARROWING-REFUSED@v2`.

3. **Follow-on `revise` obligations (`admission`, then `document_codec`):**
   - Add `telemetry_capture::capture::arm` assertions in `admission/` (all 13 `@v2` branches) and `document_codec/` (all 7 `@v2` branches), and update out-of-date `Covers:` headers across unit tests and doctests in both folders.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/document_codec`.
- **Built sibling folder entering post-commit cross-reference `validate` (zero code/signature change):** `packages/settings-catalogue/src/catalogue` (built; cross-references `crate::admission` and `crate::document_codec`).
- **Unaffected sibling folders & fuzz targets:** `packages/settings-catalogue/src/{declaration,error}`, `packages/settings-catalogue/fuzz/fuzz_targets/{admission,document_codec}.rs`. Zero other workspace packages consume `settings-catalogue`.
- **Coupled revision set:** None (add no `Coupled:` line).
