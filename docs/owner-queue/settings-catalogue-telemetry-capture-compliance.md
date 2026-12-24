# Complete `settings-catalogue/{admission,document_codec,catalogue}` `telemetry-capture/capture` Cross-References, Coverage, and Dependency-Map Edge

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/document_codec`, `packages/settings-catalogue/src/catalogue`, `docs/planning/dependency-map/workflows-and-composition.md`
- **Held paths:** `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/document_codec`, `packages/settings-catalogue/src/catalogue`, `docs/planning/dependency-map/workflows-and-composition.md`
- **Raised from:** `packages/settings-catalogue` (Story 1 `US-DEV-SELF-HOST` Ring 2b `telemetry-capture` compliance audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/workflows-and-composition.md`; restated against `HEAD` `797bb024`/`1e42e348` to resolve `validate-discovery` `9d951a04`)

## Discovery Finding (Verified on Disk at `HEAD` `797bb024`/`1e42e348`)

- **Governing planning sources and manifest status:**
  - `packages/settings-catalogue/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]`.
  - Built sibling folders `packages/settings-catalogue/src/declaration` and `packages/settings-catalogue/src/error` emit zero `tracing` spans/events and have zero defects.
  - None of `admission`, `document_codec`, or `catalogue` defines any local `tracing::Subscriber`, calls `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, or uses any warm-up loop, sleep, or capture-serialization lock. Both `admission` and `document_codec` already import and call `telemetry_capture::capture::arm` directly in tests, whereas `catalogue` wraps `telemetry_capture::capture::arm` in a local test helper `arm_catalogue_telemetry()` (`packages/settings-catalogue/src/catalogue/test.rs:49–54`).
  - `docs/planning/dependency-map/workflows-and-composition.md` already declares the `telemetry-capture` (`test-support`) edge for `settings-catalogue/catalogue` (lines 21 and 190).
- **Defects verified across `packages/settings-catalogue/src/{admission,document_codec,catalogue}` and `docs/planning/dependency-map/workflows-and-composition.md`:**
  1. **Missing `telemetry-capture` edge on `settings-catalogue/admission` in `docs/planning/dependency-map/workflows-and-composition.md`:** `packages/settings-catalogue/src/admission/admit_mutation.rs` emits `"admit_settings_mutation"` spans and `"settings_admission_refused"` / `"settings_admission_succeeded"` events, and `src/admission/{test_admit_mutation,test_admit_invariants_and_success}.rs` import `telemetry_capture::capture::arm`, yet `docs/planning/dependency-map/workflows-and-composition.md` omits `settings-catalogue/admission` from `### Import: telemetry-capture` (line 21) and `#### settings-catalogue/admission ownership` (line 201).
  2. **`packages/settings-catalogue/src/admission` (built):** `src/admission/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` and omits `telemetry_capture::capture::arm` assertions on **13** of the 16 `BRANCH-ADMIT-*` branches of `admit_settings_mutation`.
  3. **`packages/settings-catalogue/src/document_codec` (built):** `src/document_codec/mod.rs` mentions `telemetry-capture` only in prose (line 10), omitting `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`, and omits `telemetry_capture::capture::arm` assertions on **7** of the 12 `BRANCH-IMPORT-*` branches of `import_settings_document`.
  4. **`packages/settings-catalogue/src/catalogue` (built):**
     - `src/catalogue/mod.rs` mentions `telemetry-capture` / `telemetry_capture::capture` only in prose (lines 1 and 12) and carries `#![cfg_attr(any(test, feature = "test-support"), ...)]` only for `[`clock_port::port_substitute`]` and `[`storage_port::port_substitute`]` (lines 294–298), omitting any `#![cfg_attr(test, ...)]` intra-doc cross-reference to `[`telemetry_capture::capture`]`.
     - `src/catalogue/execute.rs` instruments every invocation of `execute_settings_catalogue` with `tracing::info_span!(target: "settings_catalogue::catalogue", SETTINGS_CATALOGUE_SPAN_NAME, ...)` via `tracing::Instrument::instrument` and emits `"settings_catalogue_operation_succeeded"` (`tracing::info!`) or `"settings_catalogue_operation_refused"` (`tracing::warn!`) across all **27** `execute_settings_catalogue` `BRANCH-CATALOGUE-*` branches.
     - `src/catalogue/test.rs:49–54` defines local capture wrapper `pub(super) fn arm_catalogue_telemetry() -> CaptureGuard`, violating `docs/agents/standards/testing/tests/telemetry-capture.md` ("No other package ... wraps the capture in a harness of its own"); all **6** currently captured `BRANCH-CATALOGUE-*` branches (`test_dispatch_and_read.rs`, `test_storage_errors.rs`, `test_init_and_mutations.rs`, `test_mutations.rs`, `test_documents_and_restore.rs`, `test_migration_and_consent.rs`) call `arm_catalogue_telemetry()` instead of calling `telemetry_capture::capture::arm` directly.
     - The remaining **21** of the **27** `execute_settings_catalogue` `BRANCH-CATALOGUE-*` branches (across `test_dispatch_and_read.rs`, `test_storage_errors.rs`, `test_read_ops.rs`, `test_init_and_mutations.rs`, `test_mutations.rs`, `test_documents_and_restore.rs`, `test_restore.rs`, `test_migration_and_consent.rs`, and `test_consent.rs`) omit `telemetry_capture::capture::arm` assertions altogether. (The 11 non-`execute_settings_catalogue` branches in `src/catalogue/mod.rs` — `BRANCH-CLOSED-SET-ORDER`, the 3 identifier branches, 2 `BRANCH-BACKUP-ID-*` branches, 2 `BRANCH-CONSENT-EVENT-ID-*` branches, and 3 `BRANCH-CONSENT-TRACE-INPUT-*` branches — emit zero `tracing` spans/events and are unaffected.)

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/workflows-and-composition.md`:**
  1. Under `### Import: telemetry-capture` (line 21), update `settings-catalogue/{document_codec,catalogue}` to `settings-catalogue/{admission,document_codec,catalogue}`.
  2. Under `#### settings-catalogue/admission ownership` (line 201, `- Local & upstream imports:`), replace `, and [settlement-and-claim-ports](#import-settlement-and-claim-ports).` with `, [settlement-and-claim-ports](#import-settlement-and-claim-ports), and [telemetry-capture](#import-telemetry-capture) (`test-support`).`.
  - (`settings-catalogue/catalogue` already lists `telemetry-capture` (`test-support`) on lines 21 and 190; no additional dependency-map edit is required for `catalogue`.)
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **None required.** (`packages/settings-catalogue/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]`; `packages/settings-catalogue/src/lib.rs` requires no changes.)

## Module-Documentation Updates for Built Folders (`admission`, `document_codec`, `catalogue`)

1. **`packages/settings-catalogue/src/admission/mod.rs`:**
   - Directly after the `Cross-referenced local and upstream folders:` bullet list (line 8), add `#![cfg_attr(test, doc = "- Test-only telemetry capture (`[dev-dependencies]`, `features = [\"test-support\"]`): [`telemetry_capture::capture`].")]`.
   - Specify `#[cfg(test)]` verification of `"admit_settings_mutation"` spans and outcome events exclusively via direct `telemetry_capture::capture::arm` calls targeting `"settings_catalogue::admission"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up (`ST-03@v2`).
   - Version `Requirements:` tag `ST-03` -> `ST-03@v2`.
   - Version the **13** uncaptured `admit_settings_mutation` branches to `@v2`: `BRANCH-ADMIT-PROTOCOL-FIXED-OVERRIDE-REFUSED@v2`, `BRANCH-ADMIT-FORBIDDEN-SETTING-REFUSED@v2`, `BRANCH-ADMIT-SECRET-MATERIAL-REFUSED@v2`, `BRANCH-ADMIT-RESERVED-ACCOUNT-LINK-REFUSED@v2`, `BRANCH-ADMIT-IMMUTABLE-INFORMATIONAL-REFUSED@v2`, `BRANCH-ADMIT-CONTROL-PRINCIPAL-REQUIRED@v2`, `BRANCH-ADMIT-LOCAL-PRESENCE-REQUIRED@v2`, `BRANCH-ADMIT-ROOT-DEVICE-ONLY-REFUSED@v2`, `BRANCH-ADMIT-VALUE-DOMAIN-MISMATCH-REFUSED@v2`, `BRANCH-ADMIT-LOOSER-SETTLEMENT-TIER-REFUSED@v2`, `BRANCH-ADMIT-EMPTY-MEMBER-SET-REFUSED@v2`, `BRANCH-ADMIT-INCOMPATIBLE-COMPOSITION-POLICY-REFUSED@v2`, `BRANCH-ADMIT-CACHE-ONLY-MODE-CONFLICT-REFUSED@v2`.

2. **`packages/settings-catalogue/src/document_codec/mod.rs`:**
   - Directly after the `Cross-referenced local and upstream folders:` bullet list (line 5), add `#![cfg_attr(test, doc = "- Test-only telemetry capture (`[dev-dependencies]`, `features = [\"test-support\"]`): [`telemetry_capture::capture`].")]`.
   - Version `Requirements:` tag `ST-03` -> `ST-03@v2`.
   - Version the **7** uncaptured `import_settings_document` refusal branches to `@v2`: `BRANCH-IMPORT-ENVELOPE-UNEXPECTED-KEY-REFUSED@v2`, `BRANCH-IMPORT-SCHEMA-VERSION-INVALID-OR-UNSUPPORTED@v2`, `BRANCH-IMPORT-METADATA-KIND-OR-TIMESTAMP-REFUSED@v2`, `BRANCH-IMPORT-SECRET-SCAN-OR-DEPTH-REFUSED@v2`, `BRANCH-IMPORT-ENTRIES-ARRAY-OR-ENTRY-SHAPE-REFUSED@v2`, `BRANCH-IMPORT-ENTRY-KEY-REFUSED@v2`, `BRANCH-IMPORT-ENTRY-VALUE-NARROWING-REFUSED@v2`.

3. **`packages/settings-catalogue/src/catalogue/mod.rs`:**
   - Directly after the `Cross-referenced local and upstream folders:` bullet list (line 7), add `#![cfg_attr(test, doc = "- Test-only telemetry capture (`[dev-dependencies]`, `features = [\"test-support\"]`): [`telemetry_capture::capture`].")]`.
   - Update line 12 to specify `#[cfg(test)]` verification of `SETTINGS_CATALOGUE_SPAN_NAME` spans and `"settings_catalogue_operation_succeeded"` / `"settings_catalogue_operation_refused"` outcome events exclusively via direct `telemetry_capture::capture::arm` calls targeting `"settings_catalogue::catalogue"` with bounded `max_records` across every `execute_settings_catalogue` branch, with zero local subscriber, zero local capture wrapper/harness (forbidding wrappers such as `arm_catalogue_telemetry()`), zero lock, and zero warm-up (`ST-03@v2`, `RO-05@v2`).
   - Version `Requirements:` tags `ST-03` -> `ST-03@v2` and `RO-05` -> `RO-05@v2`.
   - Version **all 27** `execute_settings_catalogue` `BRANCH-CATALOGUE-*` branches to `@v2` (leaving the 11 non-tracing identifier/value branches unversioned):
     - **6 branches replacing the local `arm_catalogue_telemetry()` wrapper with direct `telemetry_capture::capture::arm` calls:** `BRANCH-CATALOGUE-INVALID-CLOCK-TIMESTAMP-REFUSED@v2`, `BRANCH-CATALOGUE-STORAGE-ERROR-PROPAGATED@v2`, `BRANCH-CATALOGUE-INIT-OR-REINSTALL-PRESERVING-OVERRIDES-SUCCESS@v2`, `BRANCH-CATALOGUE-UPDATE-OR-RESET-BACKUP-APPLY-AND-TRACE-SUCCESS@v2`, `BRANCH-CATALOGUE-IMPORT-BACKUP-APPLY-AND-TRACE-SUCCESS@v2`, `BRANCH-CATALOGUE-MIGRATION-PLAN-PREPARED-SUCCESS@v2`.
     - **21 uncaptured branches adding direct `telemetry_capture::capture::arm` assertions:** `BRANCH-CATALOGUE-READ-ONLY-UNEXPECTED-SINGLE-USE-PROOF-REFUSED@v2`, `BRANCH-CATALOGUE-CONTROL-PRINCIPAL-REQUIRED-REFUSED@v2`, `BRANCH-CATALOGUE-STORED-ROW-CORRUPT-OR-FORBIDDEN-REFUSED@v2`, `BRANCH-CATALOGUE-QUERY-SCHEMA-IDENTICAL@v2`, `BRANCH-CATALOGUE-READ-EFFECTIVE-SETTINGS-SUCCESS@v2`, `BRANCH-CATALOGUE-INIT-PRESENCE-OR-BATCH-REFUSED@v2`, `BRANCH-CATALOGUE-INIT-ONBOARDING-ADMISSION-REFUSED@v2`, `BRANCH-CATALOGUE-UPDATE-OR-RESET-ADMISSION-OR-IMMUTABILITY-REFUSED@v2`, `BRANCH-CATALOGUE-UPDATE-OR-RESET-BACKUP-ENCODE-OR-ROW-CEILING-REFUSED@v2`, `BRANCH-CATALOGUE-EXPORT-EMPTY-OR-ENCODE-REFUSED@v2`, `BRANCH-CATALOGUE-EXPORT-SUCCESS@v2`, `BRANCH-CATALOGUE-IMPORT-PRESENCE-OR-DOCUMENT-CODEC-REFUSED@v2`, `BRANCH-CATALOGUE-RESTORE-BACKUP-MISSING-MALFORMED-OR-VERSION-REFUSED@v2`, `BRANCH-CATALOGUE-RESTORE-BACKUP-EXACT-SUCCESS@v2`, `BRANCH-CATALOGUE-MIGRATION-NON-STORE-ROOT-OR-SAME-PATH-REFUSED@v2`, `BRANCH-CATALOGUE-MIGRATION-COINCIDING-ROOTS-REFUSED@v2`, `BRANCH-CATALOGUE-MIGRATION-TICKET-MISSING-OR-MISMATCHED-REFUSED@v2`, `BRANCH-CATALOGUE-RECORD-CONSENT-TRACE-REFUSED@v2`, `BRANCH-CATALOGUE-RECORD-CONSENT-TRACE-SUCCESS@v2`, `BRANCH-CATALOGUE-READ-CONSENT-TRACE-LIMIT-REFUSED@v2`, `BRANCH-CATALOGUE-READ-CONSENT-TRACE-SUCCESS@v2`.

4. **Follow-on `revise` obligations (`admission`, then `document_codec`, then `catalogue`):**
   - `admission/`: add direct `telemetry_capture::capture::arm` span and outcome-event assertions for all 13 `@v2` branches and update out-of-date `Covers:` headers (`ST-03@v2`, `BRANCH-ADMIT-*@v2`) across unit tests and doctests.
   - `document_codec/`: add direct `telemetry_capture::capture::arm` span and outcome-event assertions for all 7 `@v2` branches and update out-of-date `Covers:` headers (`ST-03@v2`, `BRANCH-IMPORT-*@v2`) across unit tests and doctests.
   - `catalogue/`: delete `arm_catalogue_telemetry()` (and its `telemetry_capture` import) from `src/catalogue/test.rs`, replace all 6 wrapper call sites with direct `telemetry_capture::capture::arm(ArmCaptureParams { targets: vec!["settings_catalogue::catalogue".to_owned()], max_records: ... })` calls, add direct `telemetry_capture::capture::arm` span and outcome-event assertions across all 21 uncaptured `BRANCH-CATALOGUE-*@v2` branches, and update out-of-date `Covers:` headers (`ST-03@v2`, `RO-05@v2`, `BRANCH-CATALOGUE-*@v2`) across unit tests (`test_*.rs`) and doctests (`src/catalogue/execute.rs:314`, `src/catalogue/interface_types.rs:45,124,222`).

## Coordination with `docs/owner-queue/settings-catalogue-remove-unused-port-dependencies.md`

- Both corrections touch `packages/settings-catalogue/src/admission` and `packages/settings-catalogue/src/catalogue` in `Held paths`, so they must be applied sequentially rather than concurrently.
- Their edits are disjoint and commute cleanly (`settings-catalogue-remove-unused-port-dependencies.md` removes four unused port cross-references and Cargo-refreshes lockfiles with zero `revise` runs; this proposal inserts `#![cfg_attr(test, ...)]` after the cross-reference list and versions `@v2` tags for follow-on `revise`).

## Reach and Coupled Revision Set

- **Affected built folders (`3` total, all built on `HEAD` `797bb024`/`1e42e348`):**
  - `packages/settings-catalogue/src/admission` (**built**)
  - `packages/settings-catalogue/src/document_codec` (**built**)
  - `packages/settings-catalogue/src/catalogue` (**built**)
- **Unaffected sibling folders & fuzz targets:** `packages/settings-catalogue/src/{declaration,error}` (**built**; emit zero `tracing` spans/events), `packages/settings-catalogue/fuzz/fuzz_targets/{admission,document_codec}.rs`. Zero other workspace packages consume `settings-catalogue`.
- **Coupled revision set:** None (add no `Coupled:` line).
