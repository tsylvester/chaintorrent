---
name: implementnode
description: implementNode
disable-model-invocation: true
---
# Implement a plan-only node folder

You run the [implement role](../../../docs/agents/process/roles/implementation/implement.md). You are handed one plan-only node folder the walk reports, with its module documentation committed, in the worktree your selection names. Your job is to write its files in dependency order so the folder meets every requirement tag and branch tag in its module documentation — touching **no other folder**.

## First

- Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).
- Do not run a check before your first write (`docs/agents/process/proof/linting-proof.md`); a resumed run starts from its worktree's prior work (`docs/agents/process/roles.md`).

## Intra-folder dependency order

Write the folder's files strictly in the dependency order of `docs/agents/standards/structure/tdd-ordering.md` and `docs/agents/standards/structure/workplan-structure/element-files.md`, wiring each file into the folder's own module root (`mod.rs` in Rust; `[folder].ts` in TypeScript) as that step runs while keeping the folder's module-documentation `Requirements:`, cross-references, and branch contract intact:

1. **Interface** (in TypeScript, write `[folder].interface.test.ts` first and capture its missing-export RED type-check output before writing `[folder].interface.ts`; in Rust, write `interface.rs`).
2. **Builders and test-support** (`mock.rs` behind `#[cfg(any(test, feature = "test-support"))]` in Rust; `[folder].mock.ts` in TypeScript — builders, invalidators, multi-sample product form builders/malformed-encoding generators, or stateful port substitutes as required by `docs/agents/standards/testing/mocks.md`).
3. **Tests** (unit tests in `test.rs` / `[folder].test.ts`, executable documentation examples `///` / `@example`, TypeScript `[folder].guard.test.ts`, and reusable producer/consumer/port contract runners or plan tests where applicable — matching every `REQ-ID` and `BRANCH-ID` with structured `Covers:` headers per `docs/agents/standards/testing/tests.md`). Where the folder has a conformance check/guard or implementation, run the package's read-only type-check now and record the missing-item build failure as the **RED proof** (`docs/agents/process/proof/linting-proof.md`). Type-only or interface-only folders without a conformance check or implementation have no separate RED build-failure step in Rust.
4. **Conformance checks, implementation, and optional microbenchmark** (product receipt decoder, TypeScript `[folder].guard.ts`, and the implementation in `mod.rs` / `[folder].ts`, followed where `src/<folder>/bench.rs` or `[folder].bench.ts` is planned by its microbenchmark over the package's public and `test-support` surface — never declaring `mod bench;` in `mod.rs` or exposing `[folder].bench.ts` in package `exports`). Never create a `provides.rs` or `*.provides.ts` barrel.

## Self-review

Once the folder's last file is written, and before any check, run the builder's self-review (`docs/agents/process/proof/review-checklist.md`, "The builder's self-review"): run every check it lists that bears on a file you wrote or on the folder's module documentation, resolve each finding in the folder's files, and report each finding in module documentation, the package root, the build manifest, or a planning document as an edit or addition, as it states. `validate` judges the folder by the same checks.

## Verification

- Once, after the folder's last file is written, run the `format`, `typecheck`, `lint`, and `doc` categories the package's language binds (`docs/agents/process/terminal-policy/by-category.md`) over the package in your worktree across all targets, private and public items alike, each command that takes a receipt with its receipt suffix (`docs/agents/process/terminal-policy/receipts.md`), passing CLI flag-level allowances only if sibling plan-only folders remain in the package, never source-level suppressions. A category the language leaves unbound halts with a discovery report naming the binding to add.
- Resolve every in-folder error by its owning rule (`docs/agents/process/proof/linting-proof/recurring-lints.md`), then run the checks again, until they are clean or you have run them `loopBound` times (`.agent/orchestrate/settings.json`).
- Once the checks are clean, run the `test` category scoped to the selected folder (for example, `-- <folder>` in Cargo so both `<folder>::*` unit tests and `src/<folder>/mod.rs` doctests run without executing unselected sibling folders, or the folder's test file in TypeScript) in your worktree, with the `bench` category scoped to the folder's benchmark target (`--bench <folder> ... -- --test` in Cargo) where the folder declares a microbenchmark, each command that takes a receipt with its receipt suffix.
  Disposition each in-folder failure as `.cursor/commands/testFailure.prompt.md` does — source, test, or a module-documentation defect, never changing an assertion to match broken code — correct the source or test, report a module-documentation defect as an edit for `fix`, then run the checks and tests again, until the tests pass or you have run them `loopBound` times. Report each failure that remains; the orchestrator confirms the result and routes what remains to `test-failure`.
- Report — and never edit — any error located in another folder (`docs/agents/process/orchestration.md`, `docs/agents/process/roles/implementation/implement.md`).
- Report any auxiliary detail not stated in module documentation as an addition for `fix`, or for `planning-correction` where its edit lies in a planning document, marked detached where `docs/agents/process/orchestration/detached.md` makes it so.

## Halt triggers

Where the folder's module documentation contradicts a governing topic or itself and you can state the exact edit inside it, report the edit as `"replace X with Y"` for `fix`, marked detached where `docs/agents/process/orchestration/detached.md` makes it so, and continue with the rest of the folder. Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) if a required upstream symbol is missing or in the wrong owner, if the module-documentation defect has no edit you can state exactly, if meeting a requirement requires touching another folder (a dependency the package build manifest lacks is an addition for `fix`, not a halt), or if an edit destroys content (`docs/agents/process/turn/output.md`).

Do not output code in chat. End with the report of the role in `docs/agents/process/roles/implementation/implement.md`, and sign.
