# Complete `plan-orchestrator/{plan_intake,declaration_graph}` `telemetry-capture/capture` Cross-References and Branch Coverage

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/plan-orchestrator/src/plan_intake`, `packages/plan-orchestrator/src/declaration_graph`
- **Held paths:** `packages/plan-orchestrator/src/plan_intake`, `packages/plan-orchestrator/src/declaration_graph`
- **Raised from:** `packages/plan-orchestrator` (Story 1 `US-DEV-SELF-HOST` Ring 2b `telemetry-capture` compliance audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/workflows-and-composition.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources and manifest status:**
  - `docs/planning/dependency-map/workflows-and-composition.md` (`### Import: telemetry-capture` line 21 and Components table rows lines 183–184) already declares `telemetry-capture` (`test-support`) on both `plan-orchestrator/plan_intake` and `plan-orchestrator/declaration_graph`.
  - `packages/plan-orchestrator/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]`.
  - Built sibling folder `packages/plan-orchestrator/src/error` emits zero `tracing` spans/events and has zero defects.
- **Defects verified across `packages/plan-orchestrator/src/{plan_intake,declaration_graph}`:**
  1. **`packages/plan-orchestrator/src/plan_intake` (built):** `src/plan_intake/mod.rs` mentions `telemetry_capture::capture` only in prose (line 108), omitting `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`, and omits `telemetry_capture::capture::arm` assertions on **14** of the 18 `BRANCH-INTAKE-*` branches of `admit_plan_document`.
  2. **`packages/plan-orchestrator/src/declaration_graph` (built):** `src/declaration_graph/mod.rs` mentions `telemetry_capture::capture` only in prose (line 125), omitting `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`, and omits `telemetry_capture::capture::arm` assertions on **1** of its 10 instrumented branches (`BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE`).

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **None required.**

## Module-Documentation Updates for Built Folders (`plan_intake`, `declaration_graph`)

1. **`packages/plan-orchestrator/src/plan_intake/mod.rs`:**
   - Directly after the `Dependencies:` bullet list (line 67, after `- [`wallet_port::declaration`]`), add `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Version `Requirements:` tag `XA-01` -> `XA-01@v2`.
   - Version the **14** uncaptured `admit_plan_document` refusal branches to `@v2`: `BRANCH-INTAKE-JSON-SYNTAX-INVALID@v2`, `BRANCH-INTAKE-ROOT-OBJECT-OR-PLAN-NAME-MALFORMED@v2`, `BRANCH-INTAKE-MISSING-SCHEMA-VERSION@v2`, `BRANCH-INTAKE-MALFORMED-SCHEMA-VERSION@v2`, `BRANCH-INTAKE-UNSUPPORTED-SCHEMA-VERSION@v2`, `BRANCH-INTAKE-COMPATIBILITY-SUITE-INVALID@v2`, `BRANCH-INTAKE-STAGES-SECTION-MALFORMED@v2`, `BRANCH-INTAKE-STAGE-ENTRY-MALFORMED@v2`, `BRANCH-INTAKE-DUPLICATE-STAGE-ID@v2`, `BRANCH-INTAKE-UNKNOWN-FAMILY@v2`, `BRANCH-INTAKE-STAGE-PARAMETERS-MALFORMED@v2`, `BRANCH-INTAKE-EDGES-SECTION-MALFORMED-OR-DUPLICATE-TARGET@v2`, `BRANCH-INTAKE-EDGE-ENTRY-MALFORMED@v2`, `BRANCH-INTAKE-MEMBER-SETTINGS-MALFORMED@v2`.

2. **`packages/plan-orchestrator/src/declaration_graph/mod.rs`:**
   - Directly after the `Dependencies:` bullet list (line 70, after `- [`wallet_port::declaration`]`), add `#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]`.
   - Version `Requirements:` tag `IC-05` -> `IC-05@v2`.
   - Version `BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE` -> `BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE@v2`.

3. **Follow-on `revise` obligations (`plan_intake`, then `declaration_graph`):**
   - Add `telemetry_capture::capture::arm` assertions in `plan_intake/` (all 14 `@v2` branches) and `declaration_graph/` (`BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE@v2`), and update out-of-date `Covers:` headers across unit tests and doctests in both folders.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/plan-orchestrator/src/plan_intake`, `packages/plan-orchestrator/src/declaration_graph`.
- **Sibling folders entering post-commit cross-reference `validate` (zero code/signature change):** Plan-only `packages/plan-orchestrator/src/{fold,saga_runner,completer}` (`fold` cross-references `plan_intake` and `declaration_graph`; `saga_runner` and `completer` cross-reference `plan_intake` / `declaration_graph` if listed in their `Dependencies:`).
- **Unaffected sibling folder & fuzz target:** `packages/plan-orchestrator/src/error` (zero `tracing`), `packages/plan-orchestrator/fuzz/fuzz_targets/plan_intake.rs`. Zero other workspace packages consume `plan-orchestrator`.
- **Coupled revision set:** None (add no `Coupled:` line).
