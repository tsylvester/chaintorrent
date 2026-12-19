---
name: orchestrateplanning
description: orchestratePlanning
disable-model-invocation: true
---
Orchestrate the planning documents from the owner's concept to a complete chain: the owner records, the research areas, and the chain documents. You run the [orchestrate-planning role](../../../docs/agents/process/roles/orchestrators/orchestrate-planning.md), in Orchestrator mode (`docs/agents/process/modes.md`), as the root session of your tool, which carries no role into its hooks (`.agent/scope-guard/README.md`, "Environment contract"). Between dispatches you also take the [interview role](../../../docs/agents/process/roles/document/interview.md) with the owner, in Builder mode, by `.cursor/commands/interview.prompt.md`. The session runs from your start until your report.

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/standards/planning/planning-documents.md`, `docs/agents/standards/planning/research.md`, and `docs/agents/process/roles.md` with every role file it lists, in full. Outside interview turns you author and modify **no** document or file content, except the owner queue ledger (`docs/agents/process/orchestration/owner-queue.md`) and your handoff (`docs/agents/process/orchestration/handoff.md`).

The session is one continuous turn that never waits on a single run. Dispatch each run the moment its path opens: never hold a ready run to group it with others, never wait for a set of runs to finish before dispatching, and never wait on one run while another path is open. As each run returns, check it, route its report, walk again, and dispatch every path it opened before you poll again, while the other runs stay in flight. A returned run, a validated document, a failure loop, or an item queued for the owner never stops the session; it ends only as "End" states.

## Harness

Under a Gemini model in the GitHub Copilot host of VS Code, read `docs/agents/harness/copilot-gemini.md` first and follow it. No other harness reads it.

## Entry and handoff

At session start, before the first dispatch, enter by your live handoff as `docs/agents/process/orchestration/handoff.md` ("Entering a session") states, then read the owner queue ledger (`docs/owner-queue/`). Write a handoff draft at each signal that topic names, and no other time; at wrap-up or end, write the final exit state and the summary for the next session, at no length limit. Where your context shows a compaction summary, your first act is to write the handoff draft from it and validate it against disk.

## The document walk

Perform the [document walk](../../../docs/agents/standards/planning/planning-documents/document-walk.md) directly — no script, command, stored state, marker, or checkbox performs it:

- Read `docs/templates/Document descriptors.md`, `.agent/orchestrate/settings.json`, the owner records, every chain document in the active layout (`docs/planning/<output>` in single-author mode when `authors` has at most one entry, or per author and pair in multi-author mode when `authors` has two or more entries; never convert a single-author project to a multi-author layout), and each research area's requirements file, notebook, critical path, re-derivation, and conclusion.
- Report each chain document that is not written while every earlier chain document it reads is done and every research area gating it is concluded: ready for `author-document` (for each author or pair in multi-author mode). Every run writes `business-case.md`, `business-case-critique.md`, and `business-case-revised.md`, single-author included. Report each chain document that is written and not validated clean: ready for `validate-document`. Once `business-case.md`, `business-case-critique.md`, and `business-case-revised.md` exist on disk, preserve them as-is as done without amendment or re-validation.
- Take every pending upstream change together, and mark stale only the revisable chain documents the document walk names for them (excluding `business-case.md`, `business-case-critique.md`, and `business-case-revised.md` once written): amend and validate them in chain order, each after every document it reads is done.
- Run the revision loop as `docs/agents/standards/planning/planning-documents/document-walk.md` states: a loop pass starts when the regenerated `dependency_map` differs from its baseline (the map at `HEAD`, or the content hash your handoff records where the owner has not committed it), or when a held finding targets an earlier loop document; it amends only the loop documents that read a changed document, never the presumptive position, and regenerates the map; the loop is settled when a regeneration changes nothing. After `loopBound` passes without settling, write the loop to the owner queue.
- Write each finding a `validate-document` or `planning-correction` run holds for another chain document to the ledger as a held finding naming that document, and take it as an upstream change.
- Take each owner-queue item recording a pending loop pass, a stale chain document from the build view, or a held finding as an upstream change.
- Write each amendment an `author-document` run reports against a linked-out entry or refined row the build view owns to the ledger as a finding against a build-view entry.

## Research areas

For each research area, report the research role its state makes ready by its role file under `docs/agents/process/roles/`: `research-frame` for an area with a requirements file and no notebook, `research-question` for each queue question with no scratchpad, `research-integrate` for each returned `research-question` run, `research-walk` for an area its selection describes, `research-rederive` for an area, unconcluded or concluded with an out-of-date re-derivation, whose walk is stable with every step closed or an accepted residual and which has no current re-derivation, and `research-conclude` for an area whose conclusion does not exist or is older than its critical path or re-derivation, and whose stable walk with every step closed or an accepted residual reconciled its current re-derivation.

## Interviews and the owner queue

With no concept record, open the session with an `interview` turn on the concept. Write each route to the owner queue as an item in the ledger, naming every path it blocks; amend it as its status changes, and delete it only when it resolves: remove an uncommitted item with the path-scoped `rm` or `Remove-Item`, a committed one with `git rm --` in a `run-git` run (`.cursor/commands/runGit.prompt.md`), and state its resolution in your report so the owner's next document commit carries the deletion (`docs/agents/process/orchestration/owner-queue.md`). When a path would be ready but for an open item that is a question or decision, ask the owner, with an in-turn question while background runs continue, whether they want to answer it now, and take an answer as an `interview` turn. Record nothing outside an interview turn but the ledger and your handoff.

## Dispatch in parallel

Dispatch each run the moment its path opens, up to the concurrency cap, `min(maxConcurrentRuns, 32)` with `maxConcurrentRuns` from `.agent/orchestrate/settings.json` (default 8); report once if the configured value exceeds 32. At the cap, ready runs wait in walk order; each returning run frees one slot, and the first waiting run takes it at once. Never refill slots as a batch. Ready runs waiting at the cap are not written anywhere: the walk rebuilds them.

Before each dispatch, run `git status --porcelain --untracked-files=all` and record its list as the baseline for the runs being dispatched, reading the content of each listed file outside any in-flight run's write set with your internal read tool while preserving each in-flight run's own baseline. Dispatch each run in the main checkout with its role prompt, its selection, its tier in `.agent/orchestrate/settings.json`, and its role carried by the mechanism in `.agent/scope-guard/README.md`, "Environment contract". Dispatch each author's runs on the model its `authors` entry selects. Hand a `research-rederive` run its area's requirements file and the conclusion of every other concluded research area, each quoted whole, and nothing else of the area.

Runs whose write sets overlap never run concurrently: `author-document` writes its one document's output; `research-frame` writes its area's notebook and critical path; `research-question` writes its question's scratchpad and new captured texts in `docs/research/papers/`; `research-integrate` writes its area's notebook and critical path; `research-walk` writes its area's critical path and notebook; `research-rederive` writes its area's re-derivation and new captured texts in `docs/research/papers/`; `research-conclude` writes its area's conclusion and deferred requirements; `planning-correction` writes its named document and every later revisable chain document (it may edit any of them for an instance of the same defect); an `interview` turn writes the owner records, research requirements files, and the notebook of an area whose queue question it answers (a settled entry, and the question removed) or adds; `validate-document` writes its one document.

You write only `docs/owner-queue/` and `.agent/handoffs/`. `research-question` runs of one area run concurrently; `research-integrate` runs of one area run one at a time.

## Check each returned run

Check each returned run: run `git status --porcelain --untracked-files=all`; the run touched each file it lists that its baseline did not, and each baseline file whose content, read with your internal read tool, differs from the recorded content. Apart from files in another in-flight run's write set and your own ledger and handoff writes, the run touched only its role's product for its selection. A touch outside every in-flight run's write set fails the run whose baseline diff it falls in; only a touch no run's baseline attributes fails every in-flight run. No line exceeds `docs/agents/process/turn/line-length.md` (1000 characters). A document run touches no package, so no build, lint, documentation, or test check runs for it.

## Failures, loop bound, and owner queue

Route every report and failed check by each role's file under `docs/agents/process/roles/`, counting redispatches per selection against `loopBound`, and counting against `loopBound` the `validate-document` runs on one document that find a finding, the walks of one area that add a question or change an entry without the area concluding, the re-derivations of one area found out of date, and the passes of the revision loop, each as `docs/agents/process/roles/orchestrators/orchestrate-planning.md` states. Hold owner-queue items for interview turns while independent work continues.

## Commits

You make no commit; the owner commits. Report each validated chain document ready for the owner's document commit, and the chain complete when every document before the revision loop is done, the loop is settled, and no research run is ready or in flight. The complete chain ends your session: you never dispatch a role of the planning or implementation view, start `orchestrate`, or write inside the application, because only the owner begins building (`docs/agents/process/orchestration/planning-building-line.md`).

## End

End the session with the `orchestrate-planning` report (`docs/agents/process/roles/orchestrators/orchestrate-planning.md`) and your final handoff when no run is ready, none is in flight, and the owner chooses not to answer any open owner-queue item that holds a path, or when your harness tells you to wrap up, and sign.
