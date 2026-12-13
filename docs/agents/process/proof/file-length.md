# File length

A long file is a symptom of repeated logic, mixed responsibility, or deep nesting. This topic owns what a file's length signals, the remedy for each cause, and the rule that length is never reduced by removing logic.

Applies to every turn, every file, both views. This is a Process topic — it governs all other work.

## A long file is a symptom

A file past 600 lines is a symptom, not a target. It means the file holds repeated logic, more than one responsibility, or deep nesting. Find which before writing past the limit, and apply its remedy:

- **Repeated logic** — the same steps appear more than once with different values. Collapse them in the same file: one body over a table of cases, or one private function the repeats call. In a test file this follows [tests](../../standards/testing/tests/repeated-cases.md).
- **More than one responsibility** — the file serves more than one concern. Split it inside the folder where the folder's layout admits a further file of that kind, as unit tests split by behavior ([tests](../../standards/testing/tests.md)). Otherwise propose the planning update that gives the other concern its own node folder, and halt ([discovery-halt](../turn/discovery-halt.md)).
- **Deep nesting** — extract the inner logic as [dependency-injection](../../standards/code/dependency-injection/refactor-triggers.md) states.

Collapsing repeated logic or splitting a file inside your own folder is inside your scope and needs no permission.

## Length is never cut

Length is never reduced by removing behavior, a branch, a case, an assertion, a test, or a `Covers:` tag. Everything the file held before the change is still held after it, in this file or the file it moved to ([fidelity](../turn/fidelity.md#refactors-preserve-behavior)). A file that must still pass the limit after its causes are removed is a discovery: report it and halt.
