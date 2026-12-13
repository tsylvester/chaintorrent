---
name: start
description: start
disable-model-invocation: true
---
In your next turn, you will begin the work loop against the node folder (or file) the user designates. That selection is your assignment (`docs/agents/process/turn/scope.md#context-the-user-hands-you`).

In **this turn**, read `docs/agents/index.md` and every Process topic it lists, plus `docs/agents/standards/structure/workplan-structure.md` and `docs/agents/standards/structure/tdd-ordering.md`.

Before you reason about anything, read — this is a gate (`docs/agents/process/turn/loop.md`):

- If a node folder was designated, read its module root (`Requirements:`, cross-references, and branch contract), its package build manifest and package root, and the module documentation of the folders it cross-references.
- In `docs/agents/index.md#implementation-routing`, read every Standards topic governing the files of that node folder (in Rust or TypeScript, matching the package's language).
- Produce a **read manifest** listing every topic and file read before any analysis (`docs/agents/process/turn/loop.md` Read canary).

Then evaluate the designated node folder strictly from the **files on disk**:

- Walk the folder's dependency order (`docs/agents/standards/structure/tdd-ordering.md`, `docs/agents/standards/structure/workplan-structure/element-files.md`):
  - **TypeScript:** `[folder].interface.test.ts` → `[folder].interface.ts` → `[folder].mock.ts` → `[folder].guard.test.ts`, `[folder].test.ts`, and `@example` JSDoc doctests → `[folder].guard.ts` and `[folder].ts`.
  - **Rust:** `interface.rs` → `mock.rs` (behind `test-support`) → `test.rs` / `test_*.rs` and `///` doctests → conformance check (receipt decoder) and `mod.rs`.
- Check each file against its governing topics and check whether every `REQ-ID` (including `@vN`) and `BRANCH-ID` (including `@vN`) in the folder's module documentation is matched by a `Covers:` header on disk.
- Identify the **first incomplete or non-compliant step** in dependency order, and run Read → Analyze → Explain → Propose → Halt (`docs/agents/process/turn/loop.md`) for that step alone. Absent an explicit instruction to edit in this turn, terminate at Propose and do not edit any file.
- Do not read unrelated sibling or consumer folders "for examples". Read only the designated folder and its declared cross-referenced dependencies.

If any blocker, missing upstream resource, wrong-owner symbol, or contract contradiction prevents fulfilling the step, produce a `docs/agents/process/turn/discovery-halt.md` report.

Declare your mode, do not output code in chat (`docs/agents/process/turn/output.md`), and sign your work (`docs/agents/process/modes.md`, `docs/agents/process/turn/traceability.md`).

Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.