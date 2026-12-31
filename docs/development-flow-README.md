# Development flow: the owner's guide

## QUICKSTART - AUTOMATED

Pick a high end agent and send `orchestratePlanning.prompt.md`, then keep answering its questions until it tells you it's done planning.

Then pick a high end agent and send `orchestrate.prompt.md`, and let it run. 

## QUICKSTART - MANUAL 

Sorry, you're going to have to read this file. 

**Jump to `Hand-feeding the planning flow` if you're impatient.** 

But answer me this hot shot, if you're so impatient... *why aren't you using the orchestrated flow?* 

## Detailed Guide 

This guide tells the owner how to enter the development flow at any point and which prompt to hand an agent from there. The flow itself is drawn in [development-flow.md](development-flow.md). The rules every agent obeys live in [docs/agents/index.md](agents/index.md), and each role's selection, product, report, and routes are declared once in its role file, listed in [docs/agents/process/roles.md](agents/process/roles.md#role-files). Where this guide and a topic differ, the topic governs.

The flow can be driven two ways:

- **Orchestrated.** The owner starts an orchestrator session, and the orchestrator walks the state of the repo, dispatches every ready role run, checks each result, routes each report, and stops only when nothing is ready or in flight. The owner answers questions, reviews the owner queue, and makes the commits the orchestrator does not.
- **Hand-fed.** The owner works a single agent through the same roles by hand, handing it one prompt and one selection at a time. The owner then does what the orchestrator would: reads the state to see what is ready, checks what the run touched, runs the checks and tests, routes the report to its next role, and commits.

Both drive the same roles with the same prompts, so the owner can switch between them at any point.

## Where the prompts live

- **Prompt text:** `.cursor/commands/<prompt>.prompt.md`. Every harness uses the same text.
- **Cursor:** each file in `.cursor/commands` is a command.
- **GitHub Copilot:** `.github/skills/<prompt, lowercased>/SKILL.md` holds the same prompt as a skill. After editing a prompt, run `node .agent/skills-sync/sync.mts` to rewrite the skills; `node --test .agent/skills-sync/sync.test.mts` fails while any skill differs from its prompt.
- **Claude Code:** `.claude/agents/<role>.md` defines each dispatched role as a subagent that reads its prompt from `.cursor/commands`; the orchestrator dispatches these. The root-session prompts (`interview`, `orchestratePlanning`, `orchestrate`) and the per-file prompts have no subagent; hand the session the prompt file itself.
- **Orchestration settings:** `.agent/orchestrate/settings.json` holds `loopBound`, the redispatch limit before a failing selection goes to the owner queue, and `authors`, the optional author list (`authors` omitted, empty, or holding one entry runs in single-author mode with one flat copy per document at `docs/planning/<output>`; two or more entries enable multi-author proposal sets and reviews), each optionally on its own model, and `testBudgets`, the per-test time and memory budgets, the memory cap, and the exceptions you grant ([Rust test performance](#rust-test-performance)). No dispatched role may write this file.

To hand a prompt to an agent, invoke it and state its selection in the same message: the milestone, package, folder, document, research area, question, scratchpad, report, or output the role works on. The selection is the run's scope.

### Role prompts

| Role | Prompt | Claude Code agent | Selection to hand it |
| --- | --- | --- | --- |
| [interview](agents/process/roles/document/interview.md) | `interview` | root session | a concept, a feature the owner names, or an owner-queue question or decision |
| [orchestrate-planning](agents/process/roles/orchestrators/orchestrate-planning.md) | `orchestratePlanning` | root session | none: it walks the planning documents itself |
| [orchestrate](agents/process/roles/orchestrators/orchestrate.md) | `orchestrate` | root session | none: it walks the folder graph itself |
| [research-frame](agents/process/roles/document/research/research-frame.md) | `researchFrame` | `research-frame` | a research area with a requirements file and no notebook |
| [research-question](agents/process/roles/document/research/research-question.md) | `researchQuestion` | `research-question` | a queue question of an area, with no scratchpad |
| [research-integrate](agents/process/roles/document/research/research-integrate.md) | `researchIntegrate` | `research-integrate` | a returned question's scratchpad |
| [research-walk](agents/process/roles/document/research/research-walk.md) | `researchWalk` | `research-walk` | an area with an empty queue and no research run in flight, a concluded area whose re-derivation no longer matches its requirements, or a concluded area with a finding against its conclusion |
| [research-rederive](agents/process/roles/document/research/research-rederive.md) | `researchRederive` | `research-rederive` | an area whose walk is stable with every step closed or an accepted residual, with no current re-derivation; hand its requirements file and every other concluded area's conclusion, each whole, and nothing else of the area |
| [research-conclude](agents/process/roles/document/research/research-conclude.md) | `researchConclude` | `research-conclude` | an area whose stable walk reconciled its current re-derivation |
| [author-document](agents/process/roles/document/author-document.md) | `authorDocument` | `author-document` | a ready chain document (with its author, and, for a review-stage document, the proposal author it reviews, in multi-author mode); in amend mode, also the upstream change |
| [validate-document](agents/process/roles/document/validate-document.md) | `validateDocument` | `validate-document` | a chain document written and not validated clean |
| [planning-correction](agents/process/roles/planning/planning-correction.md) | `planningCorrection` | `planning-correction` | a `validate` or `validate-document` finding against a planning document, an `implement`, `revise`, or `lint-complaint` addition whose edit lies in a planning document, or a reported instance with the original finding it repeats |
| [refine](agents/process/roles/planning/refine.md) | `refine` | `refine` | a milestone with no entry under `docs/planning/milestones/`, every folder of whose Entry milestones has committed module documentation |
| [frame](agents/process/roles/planning/frame.md) | `frame` | `frame` | a milestone whose Scope names its source units by folder module path |
| [plan](agents/process/roles/planning/plan.md) | `plan` | `plan` | a package holding source units the milestone's Scope names |
| [generate](agents/process/roles/planning/generate.md) | `generateNode` | `generate` | a declared or updated folder whose cross-referenced folders are validated |
| [validate](agents/process/roles/planning/validate.md) | `validateNode` | `validate` | a planned or amended folder, a built folder whose module documentation a [detached](agents/process/orchestration/detached.md) fix edited, or a documented folder whose module documentation does not conform to a source-unit row or milestone entry a planning-document edit altered, before its documentation commit, a documented folder whose module documentation cross-references a folder whose module documentation a `test-failure` run edited, or a built folder before its node commit, with its check and test output |
| [fix](agents/process/roles/planning/fix.md) | `fixNode` | `fix` | a folder with the items a `validate` report routed to its module documentation and could not apply itself, the additions and module-documentation edits an `implement`, `revise`, or `lint-complaint` report stated, or the output of a check it failed after a `validate` run |
| [implement](agents/process/roles/implementation/implement.md) | `implementNode` | `implement` | a validated, committed plan-only folder |
| [revise](agents/process/roles/implementation/revise.md) | `reviseFiles` | `revise` | a built folder with unmet or `@vN` tags, a folder that failed a check other than lint or tests with its output, or a folder with routed defects |
| [lint-complaint](agents/process/roles/implementation/lint-complaint.md) | `linterComplaint` | `lint-complaint` | a folder whose `implement`, `revise`, `test-failure`, `optimize`, or `validate` run failed lint, with the verbatim lint output |
| [test-failure](agents/process/roles/implementation/test-failure.md) | `testFailure` | `test-failure` | a folder whose tests failed, with the verbatim test output |
| [optimize](agents/process/roles/implementation/optimize.md) | `optimize` | `optimize` | a folder whose tests are over their time or memory budget, did not finish, were ended at the memory cap, or leak, with the test output and the measuring receipt's lines for the folder |
| [correction](agents/process/roles/planning/correction.md), proposing | `createCorrection` | `correction` | a discovery report naming built folders and the change they need, or a proposal `validate-discovery` found defective, with its report |
| [validate-discovery](agents/process/roles/planning/validate-discovery.md) | `validateDiscovery` | `validate-discovery` | a discovery report or a proposed correction, other than one for adopted code or a rejected story |
| [correction](agents/process/roles/planning/correction.md), applying | `applyCorrection` | `correction` | an owner-queue item whose proposed correction has been released |
| [run-checks](agents/process/roles/orchestrators/run-checks.md) | `runChecks` | `run-checks` | a worktree and the exact check and test commands to run in it, in order |
| [run-git](agents/process/roles/orchestrators/run-git.md) | `runGit` | `run-git` | the exact git commands of one step, in order |

### Interactive prompts

These prompts serve the owner working by hand inside a folder or a test file. No orchestrator dispatches them.

- `read` loads the rules and the core planning documents into a fresh session and proves the read with a manifest.
- `start` designates a node folder, finds its earliest incomplete or non-compliant file in dependency order, and proposes that step.
- `interfaceTest`, `interface`, `mock`, `unitTest`, `guardTest`, `integrate`, `guard`, and `implement` each write one file of a node folder, in the order [tdd-ordering](agents/standards/structure/tdd-ordering.md) sets: interface (preceded in TypeScript by its interface test), builders, tests, then conformance checks, guards, and the implementation.
- `check` reviews a built folder against its module documentation and every governing topic, and edits nothing.
- `auditTest` audits one test block and names the prompt that applies its remedy.
- `useMock` replaces hand-built test fixtures with builder calls.
- `clippyWarning` explains how a Clippy warning resolves by its owning rule, and halts for an instruction to apply it.
- `scope` restates the current scope in full, with each item's disposition.
- `compliance` re-anchors an agent on precedence after a rejected edit.

## Guards and who does what

The orchestrator runs as a root session, which carries no role. Every run it dispatches carries its role into the tool hooks, so the scope guard limits it to its role's paths and the terminal guard admits only read-only checks and the categories its role's entry in the allowlist names (for example, tests, benchmarks, advisory, fuzz, and format for `run-checks`); see [.agent/scope-guard/README.md](../.agent/scope-guard/README.md), "Environment contract", and [terminal-policy](agents/process/terminal-policy.md).

When hand-feeding, carry the role the same way so the guards still apply: in Claude Code, start the session with `claude --agent <role>`; in Cursor, set `AGENT_ROLE` in the session's environment. A session started with no role is a root session, and the scope guard makes no decision for it.

Only the `run-checks` runs the `orchestrate` role dispatches confirm tests, only `orchestrate` makes planning and node commits (run by its `run-git` runs), among them each chain document it brings back in step, and no agent commits the documents an `orchestratePlanning` session writes ([environment](agents/process/environment.md)). When hand-feeding, the owner runs the tests, supplies their output to the role that needs it, and makes every commit ([environment](agents/process/environment.md), [workplan-structure](agents/standards/structure/workplan-structure/commits.md)).

## Find your starting point

Read the repo's state, find the row that matches it, and start from that row's prompt. The orchestrators find this themselves: from any planning row, `orchestratePlanning` takes over; from any build row, `orchestrate` takes over.

| What the repo shows | Hand-fed prompt |
| --- | --- |
| No concept record at `docs/planning/concept.md` (an empty repo) | `interview` on the concept |
| A feature the owner wants that no feature record holds | `interview` on the feature |
| An owner-queue item that is a question or decision for the owner | `interview` on the item |
| A research requirements file with no notebook | `researchFrame` |
| A research queue question with no scratchpad | `researchQuestion` |
| A scratchpad whose answer is not yet in the area's notebook | `researchIntegrate` |
| An area with an empty queue and no conclusion, a concluded area whose re-derivation no longer matches its requirements, or a finding against a conclusion | `researchWalk` |
| An area whose walk is stable with every step closed or an accepted residual, and no current re-derivation | `researchRederive` |
| An area whose stable walk reconciled its current re-derivation | `researchConclude` |
| A chain document not yet written whose earlier documents are done and whose gating research areas are concluded | `authorDocument` |
| A written chain document not yet validated clean | `validateDocument` |
| A `validate-document` finding against a planning document that it could not apply itself, an owner-queue item of kind finding against a build-view entry, or an item answered, awaiting planning update | `planningCorrection` |
| A changed owner record, research conclusion, or done chain document, with stale chain documents not yet amended | `authorDocument` in amend mode, for each stale chain document in chain order, all pending changes together (`business-case.md`, `business-case-critique.md`, and `business-case-revised.md` are preserved as-is) |
| A regenerated dependency map that differs from the map its loop pass began with | a loop pass: `authorDocument` in amend mode on each loop document that reads a changed document, then the regenerated dependency map |
| The chain complete, with a milestone not yet refined whose Entry milestones' folders are documented and whose gating research areas are concluded | `refine` on that milestone, then `validateDocument` on each entry and subgroup file it wrote |
| A milestone whose Scope names folder module paths, with packages not yet framed | `frame` |
| Framed packages whose folders are not yet declared | `plan` on each package |
| Declared folders without module documentation, or updated folders not yet versioned | `generateNode` on each folder |
| Planned or amended folders not yet validated | `validateNode` on each folder |
| A plan-only folder, committed and validated, whose dependencies are all done | `implementNode` |
| A built folder with unmet or `@vN`-updated requirement or branch tags | `reviseFiles` |
| A built folder whose lint or tests failed | `linterComplaint` or `testFailure`, with the verbatim output |
| A built folder whose tests are slow, memory-heavy, hung, ended at the memory cap, or leaking | `optimize`, with the test output and the measuring receipt's lines |
| A discovery report that already proposes its planning update, or a proposed correction with no verdict | `validateDiscovery` |
| A discovery report against built folders that proposes no complete update, or a proposal found defective | `createCorrection` |
| An owner-queue item whose proposed correction has been released | `applyCorrection` |
| Every folder of a milestone's Entry milestones documented | `refine` on that milestone |

## Running orchestrated

### Planning

Start a root session and invoke `orchestratePlanning`. If no concept record exists, it opens with an interview on the concept. It interviews you again whenever an owner-queue item needs your answer, while dispatched runs continue. It dispatches research and document runs as they become ready, checks each, and reports each validated chain document ready for your document commit. It makes no commit. Its session ends when the regenerated dependency map and every document before it are done, or when nothing is ready and nothing waits on you.

To add a feature to a project already planned, invoke `orchestratePlanning`, ask for an interview on the feature, and the orchestrator walks the resulting upstream change through every later chain document.

### Building

Building starts only when you start it: a complete chain is never an instruction to begin ([orchestration](agents/process/orchestration/planning-building-line.md)). Start a root session and invoke `orchestrate`. It walks the milestones and the folder graph, dispatches every ready planning and build run, hands the checks and tests to `run-checks` runs, routes failures through `lint-complaint`, `test-failure`, `optimize`, `revise`, `fix`, and `correction`, has `validate-discovery` judge each discovery, and makes each planning commit and node commit as its set comes clean.

When building changes what a planning document should say, `orchestrate` brings the documents back in step itself, in a [document pass](agents/standards/planning/planning-documents/document-walk.md#the-document-pass): it validates each changed document, amends each one that reads it, and commits each once it is clean. The build doesn't wait for it, and you don't need to run `orchestratePlanning` to clear it. You are asked only what the rules and sources can't settle. A new or changed story, a new document, research, and a survey of existing code still take an `orchestratePlanning` session.

Its report lists every run, every commit, each planning document it amended and why, and the open owner-queue items. It keeps its handoff at `.agent/handoffs/<role>@<entry sha>.md` current path by path, updating each path's line as its runs are dispatched and return and as its commits land; the next session, or the same one after a crash or compaction, checks each path's line against disk before acting on it, instead of rebuilding the whole state ([handoff](agents/process/orchestration/handoff.md)). Both orchestrators dispatch each run the moment its path opens, up to `maxConcurrentRuns` (default 8, at most 32) in `.agent/orchestrate/settings.json`.

### The owner queue

Anything the rules and sources cannot settle waits for you in the owner queue, a ledger of one file per item under `docs/owner-queue/` ([owner queue ledger](agents/process/orchestration/owner-queue.md)): a question or decision, a discovery report, a proposed correction, a live adapter drift, a finding against a build-view entry, a handoff discrepancy, a deferred item, or a selection that exhausted `loopBound`. An item of kind upstream change is there only to carry a planning realignment between sessions: it needs nothing from you, and the next session of either orchestrator takes it.

The orchestrator keeps working everything that does not depend on it, and when an item is the only thing holding a path, it asks whether you want to answer it now. A question is answered in an interview turn; one you can't answer becomes research. An answer that changes a build-view entry is marked `answered, awaiting planning update` until `planningCorrection` applies it. An item is deleted only when it resolves.

While building, a discovery report or proposed correction goes to `validate-discovery` before you are asked about it. It checks the finding against the planning documents, the solution against the rules, what the change reaches against the code, and every proposed value against its source. Then one of these happens:

- **Validated:** it is released without you, and `correction` applies it. The session's report lists each one. To take one back before it is applied, set its item to `open`.
- **Not a discovery:** the sources already settle it, so the run that halted resumes with the answer.
- **Defective:** `correction` revises the proposal and it is validated again, up to `loopBound` times.
- **Yours to decide:** it waits for you as a question or decision, with the exact question and each compliant answer.

You alone release a change to adopted code or the correction a rejected story takes, by setting the item's status to `released`. You can release any other proposal the same way without waiting for its verdict.

## Hand-feeding the planning flow

### Concept and features

- Invoke `interview` on the concept, or on a feature. The agent asks, one subject at a time, and records only what you state, in the concept record or feature record and in a requirements file for each research area you open.
- Each outcome you seek without a known method becomes a research area whose requirements file names the chain document it gates. Work it as below before that document is authored.
- A record you change is an upstream change: every later chain document is amended, in chain order.

### A research area

- Invoke `researchFrame` on the area. It writes the notebook, holding the backward chain and the research queue, and the critical path.
- For each queue question with no scratchpad, invoke `researchQuestion` on that question. Questions of one area can run at the same time, each in its own session.
- For each returned scratchpad, invoke `researchIntegrate`, one at a time per area. An entry that conflicts with a settled or excluded entry routes to `researchWalk`.
- With the queue empty and no research run in flight, invoke `researchWalk`. If it adds questions, return to `researchQuestion`. If a step needs a decision only you can make, answer it through `interview`.
- When the walk is stable with every step closed or an accepted residual and the area has no current re-derivation, invoke `researchRederive` in a fresh session, handing it the area's requirements file and the conclusion of every other concluded area, each whole, and nothing else. Then invoke `researchWalk` again so it reconciles the re-derivation.
- When a stable walk has reconciled the current re-derivation, invoke `researchConclude`. Its conclusion gates the document the requirements file names.

### The chain documents

The chain order, each document's template and output, and the single-author vs. optional multi-author layout are set by [planning-documents](agents/standards/planning/planning-documents/chain.md) and [authors](agents/standards/planning/planning-documents/authors.md); `.agent/orchestrate/settings.json` holds `authors`.

- In single-author mode (`authors` omitted, empty, or holding one entry), every chain document has one flat copy at `docs/planning/<output>` and the business case, critique, and revised business case are still written; agents never convert a single-author project into a multi-author layout.
- A chain document is ready when every earlier chain document it reads is done and every research area gating it is concluded. Invoke `authorDocument` on it (in multi-author mode, naming the author and, for a review-stage document, the proposal author it reviews, authoring each author's copy).
- Invoke `validateDocument` on the written document. It applies each finding against that document whose edit it can state exactly; if it edited, validate it again. A clean report with no edit means the document is done: make its document commit.
- A finding it could not apply routes to `planningCorrection` for the named document; then validate it again. A finding against another document that the rules or sources settle is part of that document's next amendment. An open question or an unresolved finding goes to the owner queue, to answer through `interview`.
- Once written on disk, `business-case.md`, `business-case-critique.md`, and `business-case-revised.md` are preserved as-is and are never revised during later revision passes. After upstream changes, invoke `authorDocument` in amend mode on each stale chain document (each revisable document that reads a changed one), all pending changes together, in chain order, each validated before the one after it; an amendment that changes nothing stops there.
- The documents from the presumptive dependency map through the milestones form the revision loop, closed by the regenerated dependency map. When the regenerated map changes, run a loop pass; the loop is settled when a regeneration changes nothing, and goes to the owner queue after `loopBound` passes.
- The chain is complete when every active chain document before the revision loop is done and the loop is settled. Planning ends there. Building begins only when you start it.

## Hand-feeding the build flow

The build flow works one milestone at a time, in the dependency order of [milestones.md](planning/milestones.md); each refined milestone's Scope lives in its entry under `docs/planning/milestones/`. When hand-feeding, you perform the walk: a folder is ready when every folder it depends on is done, and a folder is done when it is committed and meets its requirements ([workplan-structure](agents/standards/structure/workplan-structure/walk.md)).

### Planning a milestone

- Invoke `refine` on the milestone once every folder of its Entry milestones is documented and every research area gating it is concluded. It refines the planning documents until the milestone's Scope names each source unit by its folder module path. Invoke `validateDocument` on each entry and subgroup file it wrote, then make its planning-document commit. After that, or after any other planning-document commit that changes a chain document, invoke `validateDocument` on each one it changed and `authorDocument` in amend mode on each document that reads it, in chain order.
- Where the milestone adds to a folder an earlier story uses, such as an orchestrator, leave those additions unbuilt until you have accepted that story ([walk](agents/standards/structure/workplan-structure/walk.md), "Held additions"). The rest of the milestone goes ahead. Once you accept it, invoke `frame` and `plan` for that package again.
- Invoke `frame` on the milestone. It creates each plan-only package the milestone needs and declares every manifest dependency its folders will use.
- Invoke `plan` on each package `frame` reports. It declares each plan-only folder at its package root with its cross-references.
- Invoke `generateNode` on each folder `plan` reports, once the folders it cross-references are validated. It writes the folder's `Requirements:` tags and branch contract.
- Invoke `validateNode` on each planned folder. A finding against the folder's module documentation goes to `fixNode`, then back to `validateNode`; a finding against a planning document goes to `planningCorrection`.
- When every planned or amended folder in the touched packages is validated clean and the workspace builds, make the planning commit.

### Building a folder

- Invoke `implementNode` on a plan-only folder whose dependencies are all done. It writes the folder's files in dependency order and records its RED proofs, then reports its lint evidence, any additions the module documentation did not state, and any error in another folder.
- Run the package's format-check, typecheck, lint, doc, and test categories from `.agent/terminal-guard/allowlist.json` (and advisory when a manifest or lockfile changed), as the `orchestrate` prompt lists them under "Check each returned run". A format-check failure confined to the run's own files needs no prompt: run the package's format category and check again. A lint failure goes to `linterComplaint` with the verbatim output; a test failure goes to `testFailure` with the verbatim output; any other failed check goes to `reviseFiles` with its output.
- `linterComplaint` and `testFailure` each state every in-folder correction as `"replace X with Y"` and halt; tell the same session to apply them, then run the checks and tests again. A defect spanning folders goes to the owner queue, and a pending test waits on its blocking correction.
- `implementNode` and `reviseFiles` run their package's tests in their worktree and fix their own in-folder failures before they return; `testFailure` takes only the failures that remain.
- Where the workspace defines the `measure` profile, run the folder's tests as the measuring test run and read the measuring receipt ([Rust test performance](#rust-test-performance)). A test over its budget, ended at the time limit or the memory cap, or leaking goes to `optimize` with the test output and the receipt's lines for the folder. Like `testFailure`, it states each in-folder remedy as `"replace X with Y"` and halts; tell the same session to apply them, then measure again. A cost it reports as inherent to a requirement is yours to grant or refuse as an exception.
- `validateNode` applies each in-folder finding whose edit it can state exactly; after it edits, run the checks and validate again.
- Additions and module-documentation edits an `implementNode`, `reviseFiles`, or `linterComplaint` run states go to `fixNode`, or to `planningCorrection` where an addition's edit lies in a planning document.
- When the checks and tests pass, invoke `validateNode` on the built folder with their output. A finding against its files goes to `reviseFiles`; a finding against its module documentation goes to `fixNode`.
- When `validateNode` reports the folder clean and every check passes with no error and no warning, make its node commit. The folders that depend on it become ready.

To work a folder file by file instead of by `implementNode`, invoke `start` on the folder; it proposes its earliest incomplete step. Then hand each file to its per-file prompt in the order [tdd-ordering](agents/standards/structure/tdd-ordering.md) sets, one file per turn, telling the agent to edit. Review the finished folder with `check`, and audit any test block with `auditTest`.

### Corrections to built folders

- An `implement` or `revise` run that meets an error in a built folder it may not touch reports it. Invoke `createCorrection` on that report. It proposes the planning update in its report and writes nothing.
- Invoke `validateDiscovery` on the proposal in a fresh session, or review it yourself. A defective proposal goes back to `createCorrection` with the report, and a question it reports is yours to answer. A discovery report that already proposes its planning update can go straight to `validateDiscovery`.
- Once the proposal is validated, or you release it, invoke `applyCorrection` with it. It versions the affected tags (`REQ-ID@vN`, `BRANCH-ID@vN`) and updates module documentation, package roots, manifests, and named planning documents.
- Invoke `validateNode` on each updated folder, then make the planning commit. The walk then reports each amended built folder for `reviseFiles`; folders a single correction changes together are revised and committed together as a coupled revision.

### Closing a milestone

A milestone is ready to refine once every folder of its Entry milestones is documented; it does not wait for them to be built. Invoke `refine` on each milestone that becomes ready.

## Rust test performance

Every test runs inside a time and memory budget, waits on nothing but its own work, and leaves nothing running ([test cost](agents/standards/testing/tests/test-cost.md)). For Rust packages the orchestrator measures each test and sends any that break those rules to the [optimize](agents/process/roles/implementation/optimize.md) role, which makes the test or the code it drives cheaper without dropping a test, an assertion, or a `Covers:` tag.

### One-time setup

Agents cannot install anything, so these steps are yours. Measuring starts once the application's Rust workspace exists; until then the orchestrator runs `cargo test` as before.

1. Install the test runner: `cargo install cargo-nextest --locked` (0.9.98 or later; the measuring wrapper uses its experimental wrapper scripts).
2. Install the measuring wrapper from this repo: `cargo install --path .agent/nextest-measure --locked`. Reinstall it whenever `.agent/nextest-measure/` changes; the orchestrator asks you to when a receipt shows an older version.
3. When you create the workspace, add `.config/nextest.toml` at its root with the `measure` profile. The time limit at which nextest ends a hung test lies above the budget in `testBudgets.perTestSeconds`:

```toml
nextest-version = "0.9.98"
experimental = ["wrapper-scripts"]

[scripts.wrapper.measure]
command = "nextest-measure"

[profile.measure]
slow-timeout = { period = "60s", terminate-after = 2 }
leak-timeout = { period = "500ms", result = "fail" }

[[profile.measure.scripts]]
filter = "all()"
run-wrapper = "measure"
```

If nextest cannot find `nextest-measure` on your `PATH`, set `command` to the installed binary's full path. No dispatched role may write `.config/nextest.toml`, `.agent/nextest-measure/`, or `.agent/orchestrate/settings.json`; the scope guard's `protected` list holds them ([scope guard](../.agent/scope-guard/README.md)).

### What the orchestrator does

It runs each folder's tests as `cargo nextest run --profile measure`, plus `cargo test --doc` for the documentation examples nextest does not run. The wrapper appends one line per test to `target/nextest/measure/measure.tsv` in the unit's worktree: the run, the test, its time in milliseconds, its peak memory, the cap, whether the cap ended it, its exit, and the wrapper's version ([its contract](../.agent/nextest-measure/interaction.spec.md)). The orchestrator judges each line against `testBudgets` in `.agent/orchestrate/settings.json`, and routes to `optimize` each test that is over budget, that nextest ended at its time limit, that the memory cap ended, or that leaks. A folder whose tests stay over budget after `loopBound` attempts, or that `optimize` reports as inherently costly, waits for you in the owner queue.

### Budgets and exceptions

`testBudgets` holds `perTestSeconds`, `peakMemoryMiB`, the `memoryCapMiB` at which a test is ended so it cannot exhaust the machine, and `exceptions`. The defaults are a starting point; tune them to your machine. To grant a test a raised budget, add an entry under `exceptions` keyed by the test's name as the receipt shows it, holding the raised `perTestSeconds` or `peakMemoryMiB` and, under `requirement`, the requirement tag that makes the cost inherent. A test that needs a longer time limit, or more of the test threads (`threads-required`), gets an override for that test in `.config/nextest.toml`.

### Asking for help by hand

Hand an agent the `optimize` prompt with a folder, a package, or a test file, and the test output or receipt lines you have. Run by hand, it edits nothing: it states each remedy as `"replace X with Y"`, with its cause and its evidence, and halts; tell the same session to apply them. Carry the role so the guards still apply: `claude --agent optimize` in Claude Code, or `AGENT_ROLE=optimize` in Cursor.

## When a run goes wrong

- A run that halts with a discovery report has succeeded: read its report and route it as its role's file under [roles](agents/process/roles.md) states, usually to `validateDiscovery` or to `createCorrection`.
- After `loopBound` cycles of `validateNode` with `fixNode`, `reviseFiles`, or `planningCorrection` on one unit, or `loopBound` `validateDocument` runs with findings on one document, without a clean report, run the validator once more with [insanity-loop](agents/process/turn/insanity-loop.md) prepended; if findings remain, the item goes to the owner queue. Any other selection that fails `loopBound` redispatches goes to the owner queue.
- After you reject an agent's edit, hand it `compliance`. When a scope has drifted, hand it `scope`.
