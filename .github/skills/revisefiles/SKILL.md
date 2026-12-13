---
name: revisefiles
description: reviseFiles
disable-model-invocation: true
---
# Revise a built node folder (or coupled correction set)

You run the [revise role](../../../docs/agents/process/roles/implementation/revise.md). You are handed one of:

- a built node folder (or coupled correction set of built folders whose types or signatures change together) reported by the walk with unmet or `@vN`-versioned requirement or branch tags;
- a folder whose `implement`, `revise`, or `test-failure` run failed a check other than lint or tests, together with that check output; or
- a folder with a source or test defect routed by a `validate` report, together with its handoff items.

The selected folder (or coupled folder set) is your entire scope (`docs/agents/process/turn/scope.md`).

## First

- Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).
- Do not run a check before your first edit: the selection's check output or items already state the folder's condition (`docs/agents/process/proof/linting-proof.md`).

## Procedure

Work through each selected folder in dependency order (`docs/agents/standards/structure/tdd-ordering.md`):

- Bring `interface`, builders/test-support, unit tests, executable documentation examples (`///` in Rust; `@example` in TypeScript), TypeScript interface/guard tests and guards where applicable, contract tests, implementation, and optional microbenchmark (`bench.rs` / `[folder].bench.ts`, never declared via `mod bench;` in `mod.rs` or exposed in package `exports`) into full alignment with the folder's current module documentation and routed items.
- Update `Covers:` headers in unit tests and executable documentation examples to match every current `REQ-ID` (including `@vN` revisions) and `BRANCH-ID` (including `@vN` revisions), and **remove tests for retired branches** (`docs/agents/standards/testing/scopes/unit.md`).
- Preserve all valid, unaffected behavior (`docs/agents/process/turn/fidelity.md`). Never edit any unselected folder, and never edit a folder's module-documentation `Requirements:` or branch contract tags (module-documentation defects belong to `fix` or `correction`).

## Verification

- Once, after the last edit, run formatting (where allowlisted), type-checking, linting, and private+public documentation verification admitted by `docs/agents/process/terminal-policy/by-category.md` over each affected package in your worktree, each command that takes a receipt with its receipt suffix (`docs/agents/process/terminal-policy/receipts.md`) (passing plan-only CLI flag allowances only while sibling plan-only folders remain in that package, never source-level suppressions; `docs/agents/process/proof/linting-proof.md`).
- Resolve every error inside the selected folder(s), then run the checks once more. Report — and do not edit — any error located in an unselected folder (`docs/agents/process/orchestration.md`).

## Halt triggers

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) if completing the revision requires changing an unselected folder or amending module-documentation requirement/branch tags, if a required upstream resource is missing, or if an edit destroys content (`docs/agents/process/turn/output.md`).

Do not output code in chat. End with the report of the role in `docs/agents/process/roles/implementation/revise.md`, and sign.