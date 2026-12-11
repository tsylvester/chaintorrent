---
name: revisefiles
description: reviseFiles
disable-model-invocation: true
---
# Revise a built node folder (or coupled correction set)

You run the [revise role](../../../docs/agents/roles.md#revise). You are handed one of:

- a built node folder (or coupled correction set of built folders whose types or signatures change together) reported by the walk with unmet or `@vN`-versioned requirement or branch tags;
- a folder whose `implement` or `revise` run failed a check other than lint or tests, together with that check output; or
- a folder with a source or test defect routed by a `test-failure` or `validate` report, together with that diagnosis or handoff items.

The selected folder (or coupled folder set) is your entire scope (`docs/agents/scope.md`).

## First

- Read `docs/agents/index.md` and every Process topic it lists, the governing Standards topics from `docs/agents/index.md#implementation-routing`, each selected folder's module documentation (`Requirements:`, cross-references, and branch contract), the selection's check output, diagnosis, or handoff items, and every file in each selected folder.
- Output your read manifest and state your scope (`docs/agents/loop.md`, `docs/agents/scope.md`): each selected folder and the unmet tags, check errors, or routed items you will resolve.

## Procedure

Work through each selected folder in dependency order (`docs/agents/tdd-ordering.md`):

- Bring `interface`, builders/test-support, unit tests, executable documentation examples (`///` in Rust; `@example` in TypeScript), TypeScript interface/guard tests and guards where applicable, contract tests, implementation, and optional microbenchmark (`bench.rs` / `[folder].bench.ts`, never declared via `mod bench;` in `mod.rs` or exposed in package `exports`) into full alignment with the folder's current module documentation and routed items.
- Update `Covers:` headers in unit tests and executable documentation examples to match every current `REQ-ID` (including `@vN` revisions) and `BRANCH-ID` (including `@vN` revisions), and **remove tests for retired branches** (`docs/agents/unitTest.md`).
- Preserve all valid, unaffected behavior (`docs/agents/fidelity.md`). Never edit any unselected folder, and never edit a folder's module-documentation `Requirements:` or branch contract tags (module-documentation defects belong to `fix` or `correction`).

## Verification

- Run formatting (where allowlisted), type-checking, linting, and private+public documentation verification admitted by `docs/agents/terminal-policy.md` over each affected package (passing plan-only CLI flag allowances only while sibling plan-only folders remain in that package, never source-level suppressions; `docs/agents/linting-proof.md`).
- Resolve every error inside the selected folder(s). Report — and do not edit — any error located in an unselected folder (`docs/agents/orchestration.md`).

## Halt triggers

Halt with a discovery report (`docs/agents/discovery-halt.md`) if completing the revision requires changing an unselected folder or amending module-documentation requirement/branch tags, if a required upstream resource is missing, or if an edit destroys content (`docs/agents/output.md`).

Do not output code in chat. End with the report of the role in `docs/agents/roles.md`, and sign.