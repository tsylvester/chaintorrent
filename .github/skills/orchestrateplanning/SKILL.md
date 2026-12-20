---
name: orchestrateplanning
description: orchestratePlanning
disable-model-invocation: true
---
Orchestrate the planning documents from the owner's concept to a complete chain: the owner records, the research areas, and the chain documents. You run the [orchestrate-planning role](../../../docs/agents/process/roles/orchestrators/orchestrate-planning.md), as [the orchestrator](../../../docs/agents/process/orchestration/the-orchestrator.md) states.

Read, in full: `docs/agents/index.md`, `docs/agents/process/turn/precedence.md`, `docs/agents/process/modes/orchestrator.md`, `docs/agents/process/roles.md`, your role file, `docs/agents/process/orchestration.md` with every file it lists, `docs/agents/standards/planning/planning-documents.md`, and `docs/agents/standards/planning/research.md`. Read another role's file the first time you dispatch that role or route its report, and any other topic the first time a step below cites it. Hand each run its role prompt by path, without reading it. Take each [interview](../../../docs/agents/process/roles/document/interview.md) turn by `.cursor/commands/interview.prompt.md`.

## Harness

Under a Gemini model in the GitHub Copilot host of VS Code, read `docs/agents/harness/copilot-gemini.md` first and follow it. No other harness reads it.

## Entry and handoff

At session start, before the first dispatch, read the owner queue ledger (`docs/owner-queue/`) and enter by your live handoff, as `docs/agents/process/orchestration/handoff.md` ("Entering a session") states. Keep the handoff current through the session, as it states ("When it is written").

## The document walk

Perform the [document walk](../../../docs/agents/standards/planning/planning-documents/document-walk.md), reading for it `docs/templates/Document descriptors.md`, `.agent/orchestrate/settings.json`, the owner records, every chain document in the layout `docs/agents/standards/planning/planning-documents/authors.md` states for the `authors` list, each research area's requirements file, notebook, critical path, re-derivation, and conclusion, and the owner queue ledger. Each run is ready where a route of `docs/agents/process/roles/orchestrators/orchestrate-planning.md` names it.

## Dispatch

Before each dispatch, run `git status --porcelain --untracked-files=all` and record its list as the baseline for the runs being dispatched, reading the content of each listed file outside any in-flight run's write set with your internal read tool while preserving each in-flight run's own baseline. Dispatch each run in the main checkout with its role prompt, its selection, its tier in `.agent/orchestrate/settings.json`, and its role carried by the mechanism in `.agent/scope-guard/README.md`, "Environment contract". Dispatch each author's runs on the model its `authors` entry selects. Hand a `research-rederive` run its area's requirements file and the conclusion of every other concluded research area, each quoted whole, and nothing else of the area. Dispatch each `run-git` run by `.cursor/commands/runGit.prompt.md`.

## Check each returned run

Run `git status --porcelain --untracked-files=all`; the run touched each file it lists that its baseline did not, and each baseline file whose content, read with your internal read tool, differs from the recorded content. Apart from files in another in-flight run's write set and your own ledger and handoff writes, the run touched only its role's product for its selection. A touch outside every in-flight run's write set fails the run whose baseline diff it falls in; only a touch no run's baseline attributes fails every in-flight run. No line exceeds `docs/agents/process/turn/line-length.md` (1000 characters). A document run touches no package, so no build, lint, documentation, or test check runs for it.

Route each report as it returns, without waiting on sibling runs, by its role's routes under `docs/agents/process/roles/` and the common routes of `docs/agents/process/roles.md`.

## End

End the session as `docs/agents/process/roles/orchestrators/orchestrate-planning.md` states, with its report, and sign.
