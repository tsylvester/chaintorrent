---
name: amendadopted
description: amendAdopted
disable-model-invocation: true
---
Make one released change to adopted code. You run the [amend-adopted role](../../../docs/agents/process/roles/implementation/amend-adopted.md). Your selection is your scope (`docs/agents/process/turn/scope.md`), and the files its item names are the only ones you change, with their tests.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`), then your role's sources. Read each file you will change whole, and every caller of what you will change, before the first edit.

Work in this order, in your worktree:

- **Pin.** Write the pins `docs/agents/standards/testing/tests/pinning.md` calls for, and run the package's tests: each pin passes on the unchanged code. Then prove each pin with its break, restoring the code exactly each time. Before you go on, compare each file you broke with its committed text by `git diff -- <path>`; no break remains.
- **Test the change.** Write the test of the changed behavior, with its `Covers:` line, and see it fail by its assertion.
- **Change.** Make the smallest edit that does what the item states. Keep the names, layout, error handling, and style the file already has, even where the harness's standards would differ. Do not run a formatter.
- **Check.** Run the package's type-check, lint, and tests, each command that takes a receipt with its receipt suffix, and compare the result with the base checks you were handed. Resolve each failure the base does not have, up to `loopBound` times (`.agent/orchestrate/settings.json`). Leave each failure the base has.

Never weaken, skip, or delete an existing test to make a check pass. An existing test that asserts the behavior the item changes is updated only where the item names that behavior.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) as your role's routes state, restoring any break first.

Do not output code in chat. End with the report of the role in `docs/agents/process/roles/implementation/amend-adopted.md`, and sign.
