# What a run reads

Part of [Orchestration](../orchestration.md).

A run reads only what its work uses:

- its role prompt, its own role file under [roles](../roles.md) with the common sections of [roles](../roles.md), and its mode's section in [modes](../modes.md);
- [index](../../index.md), so it can reach any single rule its work needs;
- the sources its declaration names, at the sections they cite;
- its scope and halt topics: [scope](../turn/scope.md) and [discovery-halt](../turn/discovery-halt.md); or, in their place, [document-halt](../turn/document-halt.md) for a run of the document view: [survey](../roles/document/survey.md), [author-document](../roles/document/author-document.md), [validate-document](../roles/document/validate-document.md), the [research roles](../roles/document/research.md), and [planning-correction](../roles/planning/planning-correction.md) when [orchestrate-planning](../roles/orchestrators/orchestrate-planning.md) dispatches it;
- the run topics: [precedence](../turn/precedence.md), [loop](../turn/loop.md), [output](../turn/output.md), [fidelity](../turn/fidelity.md), [line-length](../turn/line-length.md), [traceability](../turn/traceability.md#sign-your-work) ("Sign your work"), and the [Authority](authority.md), [A run is a turn](run-is-a-turn.md), [What a run reads](what-a-run-reads.md), and [Reports are the output](reports.md) sections of this topic, and the [Detached](detached.md) entry;
- for a run of the planning or implementation view, or an [author-document](../roles/document/author-document.md) or [validate-document](../roles/document/validate-document.md) run on `system_architecture`, `tech_stack`, `technical_requirements`, the `dependency_map`, or a refine entry, also [best-practices](../../standards/best-practices.md), the principle files it points to, and each section they name that bears on the run's selection;
- for a run that edits any file other than a document (a markdown or text file, or a JSON chain document; a source file holding module documentation is not one), or reviews a built folder's files, also [linting-proof](../proof/linting-proof.md), [file-length](../proof/file-length.md), [debugging](../proof/debugging.md), [instrumentation](../../standards/code/instrumentation.md), [terminal-policy](../terminal-policy.md) ([By category](../terminal-policy/by-category.md) and [Receipts](../terminal-policy/receipts.md)), and the `receipts` map in `.agent/terminal-guard/allowlist.json`.

A [run-checks](../roles/orchestrators/run-checks.md) or [run-git](../roles/orchestrators/run-git.md) run reads none of the above: only its role prompt and its selection.

A run reads no other Process topic or section: not the rest of this topic, the other role files, [environment](../environment.md), or [insanity-loop](../turn/insanity-loop.md) unless the orchestrator prepends it.
