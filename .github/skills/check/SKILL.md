---
name: check
description: check
disable-model-invocation: true
---
Enter Reviewer mode (`docs/agents/process/modes.md`) and review the nominally-completed node folder.

Re-read the folder's module documentation (`Requirements:`, cross-references, and branch contract), package manifest, package module root, and every file in the node folder from scratch, checking the final state against the folder's declared obligations and every governing topic in `docs/agents/index.md#implementation-routing` and every principle `docs/agents/standards/best-practices.md` points to.

Verify that every current `REQ-ID` (including `@vN`) and every current `BRANCH-ID` (including `@vN`) is matched by a structured `Covers:` header in the folder's unit tests or executable documentation examples, that no retired-branch tests remain, and that all Rust/TypeScript typing, boundary, family, error, guard, and mock rules hold.

Produce the EO&D report as `docs/agents/process/modes.md` defines it — findings grouped by file, each with its nature, severity, quoted evidence or failing-test proof (`docs/agents/standards/testing/tests.md`), and proposed solution.

`"No EO&D detected; residual risks: …"` is a complete and valid conclusion when the folder meets its module documentation and all governing topics. Do not manufacture non-issues and do not return `"verify if"` / `"check that"` placeholders. Do not edit files, run tests, or run denied terminal commands (`docs/agents/process/environment.md`). Explain, propose, halt.

Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.