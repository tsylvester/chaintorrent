---
name: guardtest
description: guardTest
disable-model-invocation: true
---
Write a TypeScript guard test (`[folder].guard.test.ts`) to standard. This command takes one of two inputs — identify which you were given before you read anything else.

**A node folder's module documentation** — the primary path. Write the guard test for the folder's TypeScript interface (`[folder].interface.ts`). Missing exports from `[folder].guard.ts` are the RED deliverable.

**A block remedy** — an audit or failure diagnosis found a defect in one existing block and proposed its correction (`docs/agents/tests.md#applying-a-remedy`). Rewrite that block where it sits. There is no RED here: the guard exists and its exports resolve. If the remedy lacks the block's location, the contract it should prove, or what must change, halt and name what is missing (`docs/agents/discovery-halt.md`). If handed a relocation (layer or subject misplacement) or a missing checklist case across properties, report and halt.

Given neither — no folder module documentation, no remedy — halt and say so (`docs/agents/discovery-halt.md`). Do not infer the assignment from ambient editor context (`docs/agents/precedence.md`).

Both paths: prove each owned guard in both directions with the mechanical 6-case checklist — builder output `true`; invalidator output, non-objects, and rest-destructured omitted required fields `false`. Fixtures come from `[folder].mock.ts` builders and invalidators; no casts. Every block carries the collapsed one-line `Contract` header naming the checklist case it proves and a trailing test-name comment.

**Coverage is two-dimensional: every owned guard, and every checklist case per guard.** Derive cases from `[folder].interface.ts`, never from what a guard body happens to inspect, and close with the complete enumeration of every owned guard and its checklist blocks (`docs/agents/scope.md#coverage-canary`). If a required builder or invalidator is missing, report a discovery against that mock file and halt.

Conforms to: `docs/agents/tests.md#guard`, `docs/agents/tests.md#applying-a-remedy`, `docs/agents/guards.md`, `docs/agents/mocks.md`, `docs/agents/tdd-ordering.md`.

Do only the TypeScript guard test. Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.


