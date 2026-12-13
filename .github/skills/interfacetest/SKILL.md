---
name: interfacetest
description: interfaceTest
disable-model-invocation: true
---
Write a TypeScript interface test to standard. This command takes one of two inputs — identify which you were given before you read anything else.

**A node folder's module documentation** — the primary path. Write `[folder].interface.test.ts` for the folder's TypeScript interface according to its module documentation (`Requirements:` and branch contract). The interface not yet providing the symbols is the RED deliverable: report the compiler errors and stop. A file that compiles cleanly on this path before `[folder].interface.ts` exists is a failed task (`docs/agents/standards/testing/scopes/interface.md`).

**A block remedy** — an audit or failure diagnosis found a defect in one existing block and proposed its correction (`docs/agents/standards/testing/tests/remedies.md`). Rewrite that block where it sits. There is no RED here: the interface already provides the symbols, and the file is expected to compile. If the remedy does not carry the block's location, the contract it should prove, and what must change, halt and name what is missing (`docs/agents/process/turn/discovery-halt.md`). If what you were handed is a relocation — layer or subject misplacement — report and halt.

A runtime failure diagnosis reaching this scope deserves scrutiny: interface-test blocks are typed assignments, so a runtime failure usually indicates a defect in the interface or type definition, which this command may not edit. Say so and halt rather than weakening an assertion (`docs/agents/process/turn/discovery-halt.md`, `docs/agents/standards/testing/tests.md`).

Given neither — no folder module documentation, no remedy — halt and say so (`docs/agents/process/turn/discovery-halt.md`). Do not infer the assignment from ambient editor context (`docs/agents/process/turn/precedence.md`).

Both paths: prove the contract by typed assignment — required key surfaces (`Record<keyof T, true>`), `Parameters<Fn>` surfaces, `ReturnType<Fn>` arms and flavors (including direct `MyOutput | MyError` unions without per-function wrappers for family calls, ports, acceptance functions, and orchestrators), and string-literal aliases. Never create or edit `[folder].interface.ts`. Typed literals and type-only surface assertions only: no builders, no `declare const`, no stubbed function values, no constructed values of imported types. Every block carries the collapsed `Contract` header (plus `Covers:` where proving a folder-level type requirement tag) and trailing test-name comment.

**The interface's export surface is the checklist.** Enumerate every symbol `[folder].interface.ts` declares (or will declare per the folder's contract), prove each by the form its kind takes in `docs/agents/standards/testing/scopes/interface.md`, and close with that complete enumeration (`docs/agents/process/turn/scope.md`, the coverage canary).

Conforms to: `docs/agents/standards/testing/scopes/interface.md`, `docs/agents/standards/testing/tests/remedies.md`, `docs/agents/standards/code/composition.md`, `docs/agents/standards/code/types.md`, `docs/agents/standards/code/errors-and-returns.md`, `docs/agents/standards/structure/tdd-ordering.md`.

Do only the TypeScript interface test. Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.


