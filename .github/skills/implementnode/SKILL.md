---
name: implementnode
description: implementNode
disable-model-invocation: true
---
# Implement a plan-only node folder

You run the [implement role](../../../docs/agents/roles/implement.md). You are handed one plan-only node folder the walk reports, with its module documentation committed, in the worktree your selection names. Your job is to write its files in dependency order so the folder meets every requirement tag and branch tag in its module documentation — touching **no other folder**.

## First

- Read what a run reads (`docs/agents/orchestration.md#what-a-run-reads`).
- Do not run a check before your first write: the folder starts from your worktree's clean committed state (`docs/agents/linting-proof.md`).

## Intra-folder dependency order

Write the folder's files strictly in the dependency order of `docs/agents/tdd-ordering.md` and `docs/agents/workplan-structure.md#element-files-by-language`, wiring each file into the folder's own module root (`mod.rs` in Rust; `[folder].ts` in TypeScript) as that step runs while keeping the folder's module-documentation `Requirements:`, cross-references, and branch contract intact:

1. **Interface** (in TypeScript, write `[folder].interface.test.ts` first and capture its missing-export RED type-check output before writing `[folder].interface.ts`; in Rust, write `interface.rs`).
2. **Builders and test-support** (`mock.rs` behind `#[cfg(any(test, feature = "test-support"))]` in Rust; `[folder].mock.ts` in TypeScript — builders, invalidators, multi-sample product form builders/malformed-encoding generators, or stateful port substitutes as required by `docs/agents/mocks.md`).
3. **Tests** (unit tests in `test.rs` / `[folder].test.ts`, executable documentation examples `///` / `@example`, TypeScript `[folder].guard.test.ts`, and reusable producer/consumer/port contract runners or plan tests where applicable — matching every `REQ-ID` and `BRANCH-ID` with structured `Covers:` headers per `docs/agents/tests.md`). Where the folder has a conformance check/guard or implementation, run the package's read-only type-check now and record the missing-item build failure as the **RED proof** (`docs/agents/linting-proof.md`). Type-only or interface-only folders without a conformance check or implementation have no separate RED build-failure step in Rust.
4. **Conformance checks, implementation, and optional microbenchmark** (product receipt decoder, TypeScript `[folder].guard.ts`, and the implementation in `mod.rs` / `[folder].ts`, followed where `src/<folder>/bench.rs` or `[folder].bench.ts` is planned by its microbenchmark over the package's public and `test-support` surface — never declaring `mod bench;` in `mod.rs` or exposing `[folder].bench.ts` in package `exports`). Never create a `provides.rs` or `*.provides.ts` barrel.

## Verification

- Once, after the folder's last file is written, run formatting (where allowlisted), type-checking, linting, and private+public documentation verification admitted by `docs/agents/terminal-policy.md#by-category` over the package in your worktree across all targets, each command that takes a receipt with its receipt suffix (`docs/agents/terminal-policy.md#receipt-suffix`) (`cargo fmt --all`, `cargo check --all-targets`, `cargo clippy --all-targets`, `cargo doc --no-deps --document-private-items` in Rust; `deno check` / `tsc --noEmit`, `deno lint`, `deno doc --lint` in TypeScript; passing CLI flag-level allowances only if sibling plan-only folders remain in the package, never source-level suppressions).
- Resolve every in-folder error by its owning rule (`docs/agents/linting-proof.md#recurring-lints-resolve-by-their-owning-rule`), then run the checks once more.
- Report — and never edit — any error located in another folder (`docs/agents/orchestration.md`, `docs/agents/roles/implement.md`).
- Report any auxiliary detail not stated in module documentation as an addition for `fix`, or for `planning-correction` where its edit lies in a planning document, marked detached where `docs/agents/orchestration.md#units-and-worktrees` makes it so.

## Halt triggers

Halt with a discovery report (`docs/agents/discovery-halt.md`) if a required upstream symbol is missing or in the wrong owner, if the folder's module documentation contradicts a governing topic or itself, if meeting a requirement requires touching another folder or build manifest, or if an edit destroys content (`docs/agents/output.md`).

Do not output code in chat. End with the report of the role in `docs/agents/roles/implement.md`, and sign.
