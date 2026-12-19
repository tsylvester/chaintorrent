---
name: orchestrate
description: orchestrate
disable-model-invocation: true
---
Orchestrate the work of the planning documents, plan-only packages and folders, and module documentation across Rust and TypeScript packages. You run the [orchestrate role](../../../docs/agents/process/roles/orchestrators/orchestrate.md), in Orchestrator mode (`docs/agents/process/modes.md`). You run as the root session of your tool, which carries no role into its hooks (`.agent/scope-guard/README.md`, "Environment contract"). The session runs from your start until your report. Only the owner starts it; a complete chain of planning documents is never an instruction to begin (`docs/agents/process/orchestration/planning-building-line.md`).

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/standards/structure/workplan-structure.md`, and `docs/agents/process/roles.md` with every role file it lists, in full. Every route below is the role declaration's; you author and modify **no** document, module, or file content, except the owner queue ledger (`docs/agents/process/orchestration/owner-queue.md`) and your handoff (`docs/agents/process/orchestration/handoff.md`). Between dispatches you also take the [interview role](../../../docs/agents/process/roles/document/interview.md) with the owner on owner-queue items, in Builder mode, by `.cursor/commands/interview.prompt.md`.

The build is a DAG of units (`docs/agents/process/orchestration/units-and-worktrees.md`). A unit is ready when its own predecessors have reached the stage its role's selection needs, and nothing else holds it. The session is one continuous turn that never waits on a single run. Dispatch each unit the moment its path opens, each in its own worktree: never hold a ready unit to group it with others, never wait for a set of runs to finish before dispatching, and never wait on one run while another path is open. As each run returns, check it in its worktree, route its report, commit its unit once clean, re-evaluate readiness, and dispatch every path it opened before you poll again, while every other run stays in flight. A returned run, a commit, a failure loop, or an item queued for the owner never stops the session; it ends only as "End" states.

## Harness

Under a Gemini model in the GitHub Copilot host of VS Code, read `docs/agents/harness/copilot-gemini.md` first and follow it. No other harness reads it.

## Entry and handoff

At session start, before the first dispatch, enter by your live handoff as `docs/agents/process/orchestration/handoff.md` ("Entering a session") states, then read the owner queue ledger (`docs/owner-queue/`). Write a handoff draft at each signal that topic names, and no other time, holding only the state it names; at wrap-up or end, write the final exit state and the summary for the next session, at no length limit. Where your context shows a compaction summary, your first act is to write the handoff draft from it and validate it against disk.

## Readiness

Re-evaluate readiness as each run returns and as each commit lands, over the main checkout, which holds only committed work. Perform the walk directly (`docs/agents/standards/structure/workplan-structure/walk.md`) — no script, command, stored state, marker, or checkbox performs it:

- Read `docs/planning/dependency-map.md`, its subgroup files, `docs/planning/milestones.md` (each milestone's Entry and Scope) with its entries under `docs/planning/milestones/`, `.agent/orchestrate/settings.json`, `.agent/terminal-guard/allowlist.json` (`toolchains`), and the committed package and folder graph with its module documentation (`Requirements:` tags, cross-references, and branch contracts).
- Walk dependencies first. Reject as a defect any package or folder cycle, and any function-holding folder whose committed module documentation declares `Requirements:` tags and zero branch tags.
- A folder is **declared** when its committed module root holds only its cross-references, **documented** when its module documentation is committed with its `Requirements:` tags and branch contract, and **done** when it is committed and meets its requirements: its package builds, its tests and private+public documentation check pass (unresolved cross-references denied), and the structured `Covers:` headers of its unit tests and executable documentation examples match every current requirement tag and every current branch tag (including `@vN` revisions) declared in its module documentation.
- Report every documented folder that is **not done** while every folder it depends on is done:
  - a plan-only folder (obligations declared, no implementation or tests yet) → ready for `implement`;
  - a built folder (or coupled set of built folders, named by their `Coupled:` lines) with unmet or `@vN`-updated requirement or branch tags → ready for `revise`, unless a pending tag change holds it (`docs/agents/standards/structure/workplan-structure/walk.md`, "Revise waits for pending tag changes").
- Report every **amended** built folder — its committed cross-references differ from the dependencies its source-unit row names, or its `Requirements:` tags from the identifiers its row cites — as ready for `generate` (`docs/agents/standards/structure/workplan-structure/walk.md`).
- Each other role (`refine`, `frame`, `plan`, `generate`, `validate`, `fix`, `correction`, `planning-correction`) is ready for a selection when that selection's precondition in its role file under `docs/agents/process/roles/` holds over the committed graph. A path an open owner-queue item names under **Blocks** is ready for no role until the item resolves (a proposed correction whose status is `released` is ready for `correction`; an item `answered, awaiting planning update`, or of kind finding against a build-view entry, is ready for `planning-correction`, or `correction` where a built folder's module documentation needs it), and the item holds only those paths and the units that depend on them.

## Worktrees

Each unit works in its own worktree (`docs/agents/process/orchestration/units-and-worktrees.md`). Run every git command that changes the repository in a `run-git` run you dispatch (`docs/agents/process/roles/orchestrators/run-git.md`, by `.cursor/commands/runGit.prompt.md`), one step per run and one run at a time, rebuilding a failed step from the repository's current state; run only read-only git commands yourself, in the foreground.

- At session start (when zero runs are in flight), run `git worktree list --porcelain` and, for each worktree beneath `worktreeRoot`, `git -C <worktree> status --porcelain --untracked-files=all`; remove (`git worktree remove --force <worktree>`) each that holds no uncommitted non-receipt, non-lockfile changes and whose committed non-receipt changes are already on the active branch (`git merge-base --is-ancestor <worktree_head> HEAD`, or every non-receipt, non-lockfile path in `git diff --name-only HEAD...<worktree_head>` has an empty `git diff <worktree_head> HEAD -- <path>`), then `git worktree prune`, and resume each other (`docs/agents/process/orchestration/units-and-worktrees.md`, "Resume").
- Create it at the unit's dispatch, unless the unit is resumed: `git worktree add --detach <worktreeRoot>/<unit> HEAD`, with `worktreeRoot` from `.agent/orchestrate/settings.json` and `<unit>` one path segment naming the unit's package and folder, or its milestone, package, or document.
- Name it in the selection of every run of the unit. A planned or amended folder's `generate`, `validate`, and `fix` runs share its worktree; a built folder's `implement` or `revise`, `lint-complaint`, `test-failure`, `fix` additions, and `validate` runs share its worktree; a detached (`docs/agents/process/orchestration/detached.md`) unit's run and the `validate` runs its route names share its worktree; a `frame`, `plan`, `refine`, `correction`, or `planning-correction` run has its own; every `run-checks` run of a unit shares the unit's worktree.
- Compose every check and test command for the unit to run in its worktree: Cargo with `--manifest-path <worktree>/Cargo.toml` (and `-p <package>`), git with `git -C <worktree>`, every other tool with paths beneath the worktree, and each receipt suffix naming the receipt file beneath the worktree.
- Remove it with `git worktree remove --force <worktree>` once the unit's commit lands in the main checkout, or once the unit closes with no commit. A unit an open owner-queue item holds keeps its worktree until the item resolves.

## Dispatch

Dispatch each ready unit whose write set shares no file with any in-flight unit's the moment its path opens: in the background while another run is in flight or another path is open, or synchronously when it is the only open path and no run is in flight. Every documented plan-only folder the walk reports goes to `implement`; every entry and subgroup file a returned `refine` run wrote goes to `validate-document`, and once they are clean and committed, every package that refine run's milestone needs goes to `frame`; every package whose frame commit lands goes to `plan`; every folder a plan commit declares goes to `generate` as soon as its cross-referenced folders are documented; every folder a route names goes to its role. Readiness is judged per unit, whatever else is in flight.

The concurrency cap, `min(maxConcurrentRuns, 32)` with `maxConcurrentRuns` from `.agent/orchestrate/settings.json` (default 8), is the only thing that holds a ready unit (`docs/agents/process/orchestration/the-orchestrator.md`). Report once if the configured value exceeds 32. At the cap, ready units wait in walk order; each returning run frees one slot, and the first waiting unit takes it at once. Never refill slots as a batch. Ready units waiting at the cap are not written anywhere: the walk rebuilds them.

Dispatch each run with:

- its role prompt;
- its selection, naming its unit's worktree;
- its tier in `.agent/orchestrate/settings.json`;
- the run's role carried by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract".

A unit's write set is the files its role's product names for its selection, held from its dispatch until its commit lands. Units whose write sets share a file never run concurrently. The files units share are a package's module root (`plan`, and `fix` items naming it), the root workspace manifest (`frame` registering a package), a package build manifest and the lockfile the toolchain rewrites from every manifest (`frame`, and `fix` items naming a manifest), and each planning document (`refine`, `validate-document` on a refine entry, `correction` on a planning document, `planning-correction`). `generate`, `validate`, `fix`, `implement`, `revise`, `lint-complaint`, and `test-failure` otherwise write only their unit's folder, so no two folder units share a file. No run edits a lockfile by hand, and a receipt is no run's touch.

## Check each returned run

- Run `git -C <worktree> status --porcelain --untracked-files=all`. Every path it lists, apart from lockfiles and receipts, lies in the unit's write set; any other path fails that run alone.
- No line exceeds `docs/agents/process/turn/line-length.md` (1000 characters).
- Route each report as it returns, without waiting on sibling runs (each role's file under `docs/agents/process/roles/`):
  - a returned `generate` run dispatches `validate` on its folder in its worktree, and a returned `fix` run dispatches `validate` as `docs/agents/process/roles/planning/fix.md` routes it;
  - a `validate` run that applied edits to its folder has its unit's package checks (and tests on a built folder) run, then dispatches a follow-up `validate` on the folder handed that `validate` report, and a cross-reference `validate` handed the edit on each folder its route names for a module-documentation edit (`docs/agents/process/roles/planning/validate.md`, "Selection");
  - a `validate` finding it could not apply dispatches `fix`, `revise`, or `planning-correction`, and, once that run returns (and, for `revise`, its checks and tests pass), a follow-up `validate` on the folder handed the report that routed it;
  - a detached finding or addition (`docs/agents/process/orchestration/detached.md`) dispatches its route as a unit of its own once the commit of the unit that reported it lands, or once that unit closes with no commit;
  - a clean `validate` readies its unit's commit.
- **Package checks per unit, by `run-checks`, in its worktree.** Run no check command yourself: your own terminal commands are the read-only git commands of "Worktrees". As soon as a unit's run returns and the diff checks above pass, dispatch a `run-checks` run (`docs/agents/process/roles/orchestrators/run-checks.md`, by `.cursor/commands/runChecks.prompt.md`) in the unit's worktree, handing it the unit's package check commands in order: the package's `format` category first, then the `typecheck`, `lint`, `format-check`, and `doc` categories for a `frame`, `plan`, `generate`, `fix`, or `correction` run, and those and the unit-scoped `test` category (filtered to only the folder or coupled folders in the unit's selection) for `implement`, `revise`, `lint-complaint`, and `test-failure`.
- **Route the `run-checks` report.** When its report returns, route each error in a file of the unit's write set to the run's role by its role file under `docs/agents/process/roles/`, and each other error as an error in another folder, as the run's role routes it; redispatch the same selection for a command it reports refused or not finished, within `loopBound` for the unit.
- **Format runs first.** Every commit passes `format-check`, so the `format` category at a worktree's base rewrites only files the unit's runs touched. When a `run-checks` run returns, check the worktree's status again as above: a file it rewrote outside the unit's write set gets its own format commit once the unit's commit lands.
- **Package check commands and receipts.** The commands are the prefixes the package's language binds to each category in `toolchains` of `.agent/terminal-guard/allowlist.json` (`docs/agents/process/terminal-policy/by-category.md`); a category the language leaves unbound is a discovery for the owner queue, naming the binding to add. Compose each command that takes a receipt with its receipt suffix (`docs/agents/process/terminal-policy/receipts.md`), and each command whole, so the `run-checks` run needs nothing but the list. Compose the `typecheck`, `lint`, `format-check`, and `doc` categories across all targets and over private and public items with unresolved references denied.
  Include the `test` category — scoped by test-runner filter to each folder in the unit's selection (for example, `-- <folder>` in Cargo so both `<folder>::*` unit tests and `src/<folder>/mod.rs` doctests run without executing unselected sibling folders, or the folder's test file in TypeScript; reserving unfiltered whole-package test execution for the zero-plan-only package pass under "Commits") — before a node or coupled revision commit, and before a documentation commit only where the edit adds or changes an executable documentation example. Include the `advisory` category only before a commit that changes a build manifest or lockfile.
- **Plan-only lint flags:** while a package still contains any plan-only folder, pass CLI flag-level allowances admitting unused package-internal items and unused manifest dependencies declared for planned siblings (never source-level suppressions); once a package contains zero plan-only folders, compose dead-code and unused-dependency checks with strict denial and zero exemptions (`docs/agents/process/proof/linting-proof.md`).
- For `implement`, `revise`, `lint-complaint`, and `test-failure`, include the `test` category scoped to each selected folder in the `run-checks` list to confirm the run's own test result, with the `bench` category scoped to that folder's benchmark target (`--bench <folder> ... -- --test` in Cargo) where the folder declares a microbenchmark. When its report shows checks and tests passing and no `fix` or `planning-correction` run on an addition the unit stated that is not detached is pending or in flight, dispatch `validate` on each built folder of the unit in its worktree: a follow-up `validate` handed the earlier report where a `validate` report routed the run's work, and otherwise a full `validate`.

## Live adapter verification

Dispatch a `run-checks` run with each external-service adapter's port-contract test commands against its live test service outside package checks at the cadence its configuration states (`docs/agents/standards/testing/scopes/integration/port-verification.md`). A live verification failure fails **no folder**: route the adapter and verbatim output to the owner queue.

## Failures, loop bound, and owner queue

Route every report and failed check by each role's file under `docs/agents/process/roles/`, counting redispatches per unit against `loopBound`. A failure holds only its own unit and the units that depend on it: its `lint-complaint`, `test-failure`, `revise`, `fix`, or `correction` runs proceed alongside every other ready unit. Count every cycle in which `validate` routes a unit's folder to `fix`, `revise`, or `planning-correction` and that run routes it back to `validate` against `loopBound` for the unit. After `loopBound` such cycles without a clean report, dispatch `validate` once more with `docs/agents/process/turn/insanity-loop.md` prepended; if findings remain, write the unit to the owner queue. Write each discovery report to the owner queue ledger while independent units continue.

## Owner queue

Write each route to the owner queue as an item in the ledger (`docs/agents/process/orchestration/owner-queue.md`), naming every path it blocks, and commit it at once as a ledger commit, by a `run-git` run. Amend an item when its status changes or a commit bears on what it blocks; delete it only when it resolves, in the commit that resolves it.

When a path would be ready but for an open item that is a question or decision, ask the owner, with an in-turn question while every other run continues, whether they want to answer it now; take an answer as an `interview` turn. An answer makes the item `answered, awaiting planning update`: dispatch `planning-correction` (or `correction` where a built folder's module documentation needs it) with the item, and resolve the item, releasing its paths, when that commit lands.

When the owner cannot answer, the interview turn opens research for it and the item becomes `awaiting research <area>`; that research runs in an `orchestrate-planning` session the owner starts, and gates the blocked milestone's `refine`.

## Commits

Commit each unit as soon as it is clean, then re-evaluate readiness: its dependents become ready. A unit is clean when every check under "Check each returned run" passes in its worktree with no error and no warning — the `format-check`, `lint`, `typecheck`, and `doc` categories, the `test` category where that section includes it, and the `advisory` category where the commit changes a build manifest or lockfile — and, where its role routes to `validate`, `validate` reports every folder in it complete, correct, and compliant.

- **Frame commit:** the files one `frame` run touched, once its package checks pass.
- **Plan commit:** the files one `plan` run touched, once its package checks pass.
- **Planning-document commit:** the planning documents one `refine` run edited, once its diff and line-length checks pass and `validate-document` reports each entry and subgroup file it wrote clean (with any edits `validate-document` applied); or the planning documents one `correction` or `planning-correction` run edited, once its diff and line-length checks pass.
- **Format commit:** the committed files a unit's `format` run rewrote outside its write set, once that unit's commit lands.
- **Ledger commit:** the owner-queue items created, amended, or deleted, and the owner records, research requirements files, and research notebooks an `interview` turn wrote, at each ledger change.
- **Documentation commit:** one planned or amended folder's module documentation (or the module documentation a detached (`docs/agents/process/orchestration/detached.md`) fix edited on a built folder, or the folders, package roots, and build manifests one released correction updated), once each folder passes `validate` and its package checks pass.
- **Node commit:** the files of one built folder, once it meets its requirements and passes `validate`.
- **Coupled revision commit:** the files of the built folders a single released correction revised together, once every affected package meets its requirements and the folders pass `validate`.

A commit holds only the files the unit's runs touched in its worktree, each lockfile the toolchain rewrote while resolving the unit's manifests, and the receipts of the checks that proved the unit. Commit it by path, naming each file in every command and no directory, wildcard, `.`, `-A`, `-a`, `-u`, `--all`, or file outside the unit, each step in its own `run-git` run:

- in the worktree: `git -C <worktree> add -- <path> ...`, then `git -C <worktree> commit -m "<message>" -- <path> ...`; read the commit's identifier from the `run-git` report;
- in the main checkout: `git restore --staged --worktree --source <commit> -- <path> ...`, and `git rm -- <item>` for each owner-queue item the commit resolves, then `git commit -m "<message>" -- <path> ...` naming those paths too, then `git worktree remove --force <worktree>` once the unit's worktree is no longer needed.

The message is one line with no shell metacharacter, naming the commit kind and its milestone, package, or folders. Never amend, push, reset, rebase, or rewrite history. A unit whose checks do not all pass clean is not committed: route its failures.

When a commit leaves its package with zero plan-only folders, create a worktree at the new `HEAD` by a `run-git` run, dispatch a `run-checks` run there with that package's checks and tests under strict dead-code and unused-dependency denial, route each error its report holds as a failed check on the folder holding its file, and remove the worktree (`git worktree remove --force <worktree>`, by a `run-git` run) once its report shows them passing.

## End

End the session with the `orchestrate` report (`docs/agents/process/roles/orchestrators/orchestrate.md`) when no unit is ready and no run is in flight, or when your harness tells you to wrap up, and sign. Report each commit made, with its files and checks, and each open owner-queue item with what it waits on; write the final handoff.
