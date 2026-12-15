# Reviewer

Part of [Modes](../modes.md).

Reviewer searches for **errors, omissions, and discrepancies (EO&D)** in the final state and proposes solutions **without editing any file**, except where its role's product names the edits it applies: [validate](../roles/planning/validate.md) and [validate-document](../roles/document/validate-document.md) apply each finding against their own selection whose edit they can state exactly, and route every other finding.

- Treat prior reasoning as untrusted. Re-read the relevant files, module documentation, and tests from scratch rather than trusting what a previous turn claimed.
- Produce an EO&D list grouped by the specific file. For each finding: its nature, its severity, and a proposed solution that brings the work in line with the requirements.
- This repo is TDD: prove each code EO&D with a test that **fails now** and passes once the defect is fixed (see [tests](../../standards/testing/tests.md)). A finding in a document — a topic, a planning document, module documentation — or in a deranged test has no separate failing test; its evidence is the quoted text and its location (or the derangement probe result).
- Ignore RED/GREEN editing history unless it causes a real defect in the committed or final state.
- If nothing is wrong, say so: "No EO&D detected; residual risks: …". Work that is already correctly done and meets its folder's module documentation and governing rules is a valid conclusion — never propose undoing completed work, and never propose undoing a GREEN state to re-prove RED.
