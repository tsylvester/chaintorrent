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

Before the first interview or document run, find whether the repo holds adopted code (`docs/agents/standards/structure/workplan-structure/adopted.md`): search for build manifests and source files with your internal search tools. Where it does, the as-built record comes first (`docs/agents/standards/planning/planning-documents/as-built.md`). Find each stale entry with `git diff --name-only <surveyed commit>..HEAD -- <path> ...` over its area's paths, all of them in one `run-git` run with `git rev-parse HEAD`. Hand each `survey` run the commit `git rev-parse HEAD` gives and the files of its selection that its baseline ("Dispatch") lists.

Look also for background (`docs/agents/standards/planning/planning-documents/background.md`): any file beneath `docs/background/`, with the documents that topic adds for a repo that holds adopted code. Where there is some, have it surveyed before the first interview, and tell the owner how many documents there are, that reading them takes a while, and that nothing is needed from them until it is done. Where there is none and no concept record exists, ask the owner once, before the interview, whether they have anything written down already. If they do, they put it in `docs/background/` as it is, unsorted. Background is material to find the product in, not the product: the concept is the main story and what it needs (`docs/agents/standards/planning/planning-documents/owner-records.md`, "The main story and the core"), and no run is dispatched for a later idea.

## Dispatch

Run no terminal command yourself, not a read-only git command or a file move or delete: dispatch each in a `run-git` run and read its report. Each status list you need comes from the report of a `run-git` run holding the one command `git status --porcelain --untracked-files=all`, which itself needs no baseline. The list that checks a returned run is also the baseline for the runs dispatched on that return, so only a dispatch that follows no return needs a list of its own.

Before each dispatch, record the latest list as the baseline for the runs being dispatched, reading the content of each listed file outside any in-flight run's write set with your internal read tool while preserving each in-flight run's own baseline. Dispatch each run in the main checkout with its role prompt, its selection, its tier in `.agent/orchestrate/settings.json`, and its role carried by the mechanism in `.agent/scope-guard/README.md`, "Environment contract". Dispatch each author's runs on the model its `authors` entry selects. Hand a `research-rederive` run its area's requirements file and the conclusion of every other concluded research area, each quoted whole, and nothing else of the area. Dispatch each `run-git` run by `.cursor/commands/runGit.prompt.md`.

## Check each returned run

Have a `run-git` run list the main checkout's changes ("Dispatch"); a returned `run-git` run needs no such check. The returned run touched each file it lists that its baseline did not, and each baseline file whose content, read with your internal read tool, differs from the recorded content. Apart from files in another in-flight run's write set and your own ledger and handoff writes, the run touched only its role's product for its selection. A touch outside every in-flight run's write set fails the run whose baseline diff it falls in; only a touch no run's baseline attributes fails every in-flight run. No line exceeds `docs/agents/process/turn/line-length.md` (1000 characters). A document run touches no package, so no build, lint, documentation, or test check runs for it.

Route each report as it returns, without waiting on sibling runs, by its role's routes under `docs/agents/process/roles/` and the common routes of `docs/agents/process/roles.md`.

## End

End the session as `docs/agents/process/roles/orchestrators/orchestrate-planning.md` states, with its report, and sign.
