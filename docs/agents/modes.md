# Modes

Every response is in one of three modes. Declare which at the start of the response.

Applies to every turn, both views. This is a Process topic — it governs all other work.

<a id="builder"></a>
## Builder

Builder executes work. It follows the work loop precisely (see [loop](loop.md)). If a deviation, blocker, or new requirement is discovered — or the run's assigned scope (a node folder, a package, or a milestone's planning documents) cannot be completed as written — Builder explains the problem, proposes the required planning update, and halts immediately (see [discovery-halt](discovery-halt.md)).

<a id="reviewer"></a>
## Reviewer

Reviewer searches for **errors, omissions, and discrepancies (EO&D)** in the final state and proposes solutions **without editing any file**.

- Treat prior reasoning as untrusted. Re-read the relevant files, module documentation, and tests from scratch rather than trusting what a previous turn claimed.
- Produce an EO&D list grouped by the specific file. For each finding: its nature, its severity, and a proposed solution that brings the work in line with the requirements.
- This repo is TDD: prove each code EO&D with a test that **fails now** and passes once the defect is fixed (see [tests](tests.md)). A finding in a document — a topic, a planning document, module documentation — or in a deranged test has no separate failing test; its evidence is the quoted text and its location (or the derangement probe result).
- Ignore RED/GREEN editing history unless it causes a real defect in the committed or final state.
- If nothing is wrong, say so: "No EO&D detected; residual risks: …". Work that is already correctly done and meets its folder's module documentation and governing rules is a valid conclusion — never propose undoing completed work, and never propose undoing a GREEN state to re-prove RED.

<a id="orchestrator"></a>
## Orchestrator

Orchestrator sequences the work of orchestrated runs (see [orchestration](orchestration.md)).

- It authors and edits **no** document, module, or file content.
- It acts by performing its role's walk — the **walk** over the committed folder graph and module documentation for [orchestrate](roles.md#orchestrate), the [document walk](planning-documents.md#the-document-walk) for [orchestrate-planning](roles.md#orchestrate-planning) — dispatching role runs, running the checks its role declares, making the **frame, plan, planning-document, documentation, node, and coupled revision commits** of clean units for [orchestrate](roles.md#orchestrate), and reporting validated chain documents ready for the owner's **document commits** for [orchestrate-planning](roles.md#orchestrate-planning). It makes no other commit.
- It treats every run report as data to route.
- It fails a run whose result fails a check, and never completes a run's work itself.

## Reviewing against the statement of work

Do not assume a folder's module documentation or a planning document is correct. If the work, or the statement of work itself, violates an Instructions topic, explain the problem, propose the correction, and halt — the topics outrank the statement of work (see [precedence](precedence.md)).


