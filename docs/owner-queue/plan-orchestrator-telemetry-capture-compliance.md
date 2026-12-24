# Complete `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}` `telemetry-capture/capture` Cross-References and Branch Coverage

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/plan-orchestrator/src/plan_intake`, `packages/plan-orchestrator/src/declaration_graph`, `packages/plan-orchestrator/src/fold`, `packages/plan-orchestrator/src/saga_runner`, `packages/plan-orchestrator/src/completer`
- **Held paths:** `packages/plan-orchestrator/src/plan_intake`, `packages/plan-orchestrator/src/declaration_graph`, `packages/plan-orchestrator/src/fold`, `packages/plan-orchestrator/src/saga_runner`, `packages/plan-orchestrator/src/completer`
- **Raised from:** `packages/plan-orchestrator` (Story 1 `US-DEV-SELF-HOST` Ring 2b `telemetry-capture` compliance audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/workflows-and-composition.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources and manifest status:**
  - `docs/planning/dependency-map/workflows-and-composition.md` (`### Import: telemetry-capture` heading line 19, `Consumed by` bullet line 21, and Components table rows lines 182–186) already declares `telemetry-capture` (`test-support`) on all five instrumented folders: `plan-orchestrator/plan_intake` (line 182), `plan-orchestrator/declaration_graph` (line 183), `plan-orchestrator/fold` (line 184), `plan-orchestrator/saga_runner` (line 185), and `plan-orchestrator/completer` (line 186).
  - `packages/plan-orchestrator/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]`.
  - Built sibling folder `packages/plan-orchestrator/src/error` emits zero `tracing` spans/events, omits `telemetry-capture` in `workflows-and-composition.md` (line 181), and has zero defects.
- **Defects verified across `packages/plan-orchestrator/src/{plan_intake,declaration_graph,fold,saga_runner,completer}`:**
  1. **`packages/plan-orchestrator/src/plan_intake` (built):** `src/plan_intake/mod.rs` mentions `telemetry_capture::capture` only in prose (line 107), omitting `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]` after its `Dependencies:` list (line 66), and omits `telemetry_capture::capture::arm` assertions on **14** of the 18 `BRANCH-INTAKE-*` branches of `admit_plan_document`.
  2. **`packages/plan-orchestrator/src/declaration_graph` (built):** `src/declaration_graph/mod.rs` mentions `telemetry_capture::capture` only in prose (line 126), omitting `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]` after its `Dependencies:` list (line 69), and omits `telemetry_capture::capture::arm` assertions on **1** of its 10 instrumented branches (`BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE`, line 153).
  3. **`packages/plan-orchestrator/src/fold` (plan-only):** `src/fold/mod.rs` mentions `telemetry_capture::capture` only in prose (line 175), omitting `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]` after its `Dependencies:` list (line 114). Its `Requirements:` (line 180) and branch contract already specify `tracing` / `telemetry_capture::capture` obligations and require zero `@vN` tag bumps.
  4. **`packages/plan-orchestrator/src/saga_runner` (plan-only):** `src/saga_runner/mod.rs` mentions `telemetry_capture::capture` only in prose (line 312), omitting `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]` after its `Dependencies:` list and `#![cfg_attr(any(test, feature = "test-support"), ...)]` `port_substitute` doc attributes (lines 256–261). Its `Requirements:` (line 318) and branch contract already specify `tracing` / `telemetry_capture::capture` obligations and require zero `@vN` tag bumps.
  5. **`packages/plan-orchestrator/src/completer` (plan-only):** `src/completer/mod.rs` mentions `telemetry_capture::capture` only in prose (line 183), omitting `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]` after its `Dependencies:` list and `#![cfg_attr(any(test, feature = "test-support"), ...)]` `port_substitute` doc attributes (lines 110–125). Its `Requirements:` (line 189) and branch contract already specify `tracing` / `telemetry_capture::capture` obligations and require zero `@vN` tag bumps.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **None required.**

## Module-Documentation Updates

### Built Folders (`plan_intake`, `declaration_graph`)

1. **`packages/plan-orchestrator/src/plan_intake/mod.rs`:**
   - Directly after the final `Dependencies:` bullet `- [`wallet_port::declaration`]` (line 66), add `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Version `Requirements:` tag `XA-01` (line 114) -> `XA-01@v2`.
   - Version the **14** uncaptured `admit_plan_document` refusal branches (lines 167, 169–173, 176–179, 181–184) to `@v2`: `BRANCH-INTAKE-JSON-SYNTAX-INVALID@v2`, `BRANCH-INTAKE-ROOT-OBJECT-OR-PLAN-NAME-MALFORMED@v2`, `BRANCH-INTAKE-MISSING-SCHEMA-VERSION@v2`, `BRANCH-INTAKE-MALFORMED-SCHEMA-VERSION@v2`, `BRANCH-INTAKE-UNSUPPORTED-SCHEMA-VERSION@v2`, `BRANCH-INTAKE-COMPATIBILITY-SUITE-INVALID@v2`, `BRANCH-INTAKE-STAGES-SECTION-MALFORMED@v2`, `BRANCH-INTAKE-STAGE-ENTRY-MALFORMED@v2`, `BRANCH-INTAKE-DUPLICATE-STAGE-ID@v2`, `BRANCH-INTAKE-UNKNOWN-FAMILY@v2`, `BRANCH-INTAKE-STAGE-PARAMETERS-MALFORMED@v2`, `BRANCH-INTAKE-EDGES-SECTION-MALFORMED-OR-DUPLICATE-TARGET@v2`, `BRANCH-INTAKE-EDGE-ENTRY-MALFORMED@v2`, `BRANCH-INTAKE-MEMBER-SETTINGS-MALFORMED@v2`.

2. **`packages/plan-orchestrator/src/declaration_graph/mod.rs`:**
   - Directly after the final `Dependencies:` bullet `- [`wallet_port::declaration`]` (line 69), add `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Version `Requirements:` tag `IC-05` (line 133) -> `IC-05@v2`.
   - Version `BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE` (line 153) -> `BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE@v2`.

3. **Follow-on `revise` obligations (built folders `plan_intake`, then `declaration_graph`):**
   - Add `telemetry_capture::capture::arm` assertions in `plan_intake/` (all 14 `@v2` branches) and `declaration_graph/` (`BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE@v2`), and update out-of-date `Covers:` headers across unit tests and doctests in both folders.

### Plan-Only Sibling Folders (`fold`, `saga_runner`, `completer`)

1. **`packages/plan-orchestrator/src/fold/mod.rs`:**
   - Directly after the final `Dependencies:` bullet `- [`wallet_port::acceptance`]` (line 114), add `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Zero `@vN` tag bumps (`Requirements:` at line 180 and all branch tags remain unversioned).

2. **`packages/plan-orchestrator/src/saga_runner/mod.rs`:**
   - Directly after the closing `)]` of the `#![cfg_attr(any(test, feature = "test-support"), ...)]` `port_substitute` doc attribute (lines 256–261, ending on line 261), add `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Zero `@vN` tag bumps (`Requirements:` at line 318 and all branch tags remain unversioned).

3. **`packages/plan-orchestrator/src/completer/mod.rs`:**
   - Directly after the closing `)]` of the `#![cfg_attr(any(test, feature = "test-support"), ...)]` `port_substitute` doc attribute (lines 110–125, ending on line 125), add `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Zero `@vN` tag bumps (`Requirements:` at line 189 and all branch tags remain unversioned).

## Reach and Coupled Revision Set

- **Updated folders entering `validate` toward this correction's documentation commit (all 5 directly):**
  - Built: `packages/plan-orchestrator/src/plan_intake`, `packages/plan-orchestrator/src/declaration_graph` (which then proceed to `revise` for their `@v2` tags).
  - Plan-only: `packages/plan-orchestrator/src/fold`, `packages/plan-orchestrator/src/saga_runner`, `packages/plan-orchestrator/src/completer` (zero `@vN` tags; no `revise` needed).
- **Verified intra-package `Dependencies:` edges and indirect cross-reference `validate` reach:**
  - `fold/mod.rs` (lines 4–6) cross-references `crate::error`, `crate::plan_intake`, and `crate::declaration_graph`.
  - `saga_runner/mod.rs` (lines 4–6) cross-references `crate::error`, `crate::plan_intake`, and `crate::fold`.
  - `completer/mod.rs` (lines 4–5) cross-references `crate::error` and `crate::saga_runner`.
  - Because all five folders (`plan_intake`, `declaration_graph`, `fold`, `saga_runner`, `completer`) are updated and validated directly by this correction's documentation commit, zero additional sibling folders enter cross-reference `validate` indirectly.
- **Unaffected sibling folder, fuzz target, and workspace consumers:**
  - `packages/plan-orchestrator/src/error` is untouched (emits zero `tracing`, depends solely on `boundary_wrappers`, and has zero dependency on any of the five updated folders).
  - `packages/plan-orchestrator/fuzz/fuzz_targets/plan_intake.rs` is unaffected (zero API or signature changes).
  - Zero other workspace packages consume `plan-orchestrator`.
- **Coupled revision set:** None (add no `Coupled:` line).
