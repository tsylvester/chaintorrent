---
name: audittest
description: auditTest
disable-model-invocation: true
---
Audit **one** test block — a single `test`, `it`, step, or equivalent block of the bound test framework. The block highlighted in the editor and attached to this command is your scope. How a delivered selection is treated — that it is the user's instruction and not ambient context, and that it bounds the work — is governed by `docs/agents/process/turn/scope.md`, "Context the user hands you".

**One block, never a file.** A whole-file pass produces a summary, not an audit: the probes in `docs/agents/standards/testing/tests/derangements.md` are per-block, and each one needs that block's arrangement held in full. If you were handed a file, audit its first block and report how many remain — do not sweep. If the selection spans more than one block, say so and audit only the first.

Enter Reviewer mode (`docs/agents/process/modes.md`). Read-only: do not edit the test, the source, or anything else, and do not run tests or the terminal (`docs/agents/process/environment.md`).

Before reasoning, read — this is a gate (`docs/agents/process/turn/loop.md`):

1. The selected block in full: its title, its contract header (`Covers:` and contract fields), and its body.
2. `docs/agents/standards/testing/tests.md` — the shared standards, the contract-header and `Covers:` rule, and `docs/agents/standards/testing/tests/derangements.md` in full — plus the scope file for the kind of test this is.
3. The folder's module documentation (`Requirements:` and branch contract) and the function under test, from disk. You cannot judge whether a block could have failed without reading what it calls.

Produce the read manifest before any analysis.

Judge the block on five questions, in order:

- Does the title state a behavior, or does it merely name the function?
- Does the contract header name the exact `Covers:` requirement/branch tag(s) (including `@vN`) and single branch or requirement owned by this folder?
- Does the arrangement contain the input or port-substitute variation that branch discriminates over?
- Does the action call the subject, and is the subject the function this folder owns?
- Do the assertions prove that contract (including whole outer-error equality, opaque-source downcasting, and single-use extraction on pre-effect errors), and could they have failed?

Then run every probe in `docs/agents/standards/testing/tests/derangements.md` against the block — all five, named, each with its result: incidental, tautological, contract–assertion mismatch, layer misplacement, subject misplacement. Stopping at the first hit is not an audit; a block can be two of these at once.

**If the block has no contract header** — expected, for tests written before the rule — that is itself a finding (the contract canary). Audit it against its title, reconstruct the contract its body actually proves, and propose the header as part of the remedy. Do not write the header yourself.

**If the block is a skeleton** — a header with no body, or a body not yet implemented — audit the *proposed* arrangement, action, and assertions. A contract whose stated arrangement admits no counterfactual is incidental before a line of it is written, and catching it there is the cheapest catch available.

State each finding's probe result concretely — "no-op the filter and this block still passes," "the expected id is the id the fixture was built with." A deranged test is the carve-out from Reviewer mode's failing-test requirement (`docs/agents/standards/testing/tests/derangements.md`): do not fabricate a failing test, and do not report a finding with no probe result.

"This block is sound" is a complete and valid outcome. Do not manufacture a finding to look productive, and do not return "verify that" or "check whether" placeholders — this is the verification, so perform it now (`docs/agents/process/turn/precedence.md`).

This is not `check`. That reviews a built node folder against its module documentation and governing topics; this judges one test block on its own terms.

**Name the successor.** A remedy is applied in a later, separately instructed step (`docs/agents/standards/testing/tests/remedies.md`), so a finding that does not say where it goes dead-ends. Close every finding with the command that executes it:

- **Incidental, tautological, contract–assertion mismatch** — corrected in place, in this block, by the command owning this block's scope: `unitTest`, `guardTest`, `interfaceTest`, or `integrate`. Name which.
- **Layer misplacement** — the property moves to the scope that owns it (`docs/agents/standards/testing/tests/derangements.md`): executable doc examples for public surface, unit tests for private folder/branch obligations, contract tests for product form and port declarations, plan tests for named plans, or TypeScript outer-boundary integration tests (flagging any test that names a producer-consumer stage pair or mocks both a producer and a downstream call).
- **Subject misplacement** — the block belongs to another function, so it is proposed against that function's owning node folder rather than rewritten here.

Carry the remedy forward with the finding: the reconstructed contract and `Covers:` tags, the probe result, and the block's location.

Conforms to: `docs/agents/standards/testing/tests/derangements.md`, `docs/agents/standards/testing/tests/remedies.md`, `docs/agents/process/modes.md`.

Explain, propose, halt. Do not edit (`docs/agents/process/turn/output.md`, `docs/agents/process/turn/discovery-halt.md`).

Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.