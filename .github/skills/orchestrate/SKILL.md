---
name: orchestrate
description: orchestrate
disable-model-invocation: true
---
Orchestrate the work of the planning documents, plan-only packages and folders, and module documentation across Rust and TypeScript packages. You run the [orchestrate role](../../../docs/agents/process/roles/orchestrators/orchestrate.md), as [the orchestrator](../../../docs/agents/process/orchestration/the-orchestrator.md) states, in a session only the owner starts (`docs/agents/process/orchestration/planning-building-line.md`).

Read, in full: `docs/agents/index.md`, `docs/agents/process/turn/precedence.md`, `docs/agents/process/modes/orchestrator.md`, `docs/agents/process/roles.md`, your role file, `docs/agents/process/orchestration.md` with every file it lists, `docs/agents/standards/structure/workplan-structure/walk.md`, `docs/agents/standards/planning/planning-documents/chain.md`, and `docs/agents/standards/planning/planning-documents/document-walk.md`. Read another role's file the first time you dispatch that role or route its report, and any other topic the first time a step below cites it. Hand each run its role prompt by path, without reading it. Take each [interview](../../../docs/agents/process/roles/document/interview.md) turn by `.cursor/commands/interview.prompt.md`.

## Harness

Under a Gemini model in the GitHub Copilot host of VS Code, read `docs/agents/harness/copilot-gemini.md` first and follow it. No other harness reads it.

## Entry and handoff

At session start, before the first dispatch, read the owner queue ledger (`docs/owner-queue/`) and enter by your live handoff, as `docs/agents/process/orchestration/handoff.md` ("Entering a session") states. Keep the handoff current through the session, as it states ("When it is written").

Where the repo holds adopted code (`docs/agents/standards/structure/workplan-structure/adopted.md`), do both of these before the first dispatch:

- Check the branch, as `docs/agents/process/environment.md` ("The branch") states.
- Tell the owner that building beside existing code is **untested on a real project**, that the work belongs on a clean branch made for it, and that they should review the diff before merging. Where no live handoff exists, wait for their go-ahead.

## Readiness

Perform the walk (`docs/agents/standards/structure/workplan-structure/walk.md`) over the main checkout for each path a returned run or a landed commit opens or releases, and at entry for each path the handoff does not cover or whose line does not check out, reading for it `docs/planning/story-book.md` (the Closing Order, and each story's Packages, Requirements tested, Run, and Owner sees), the User Stories of the owner records (**Accepted**), `docs/planning/dependency-map.md`, its subgroup files, `docs/planning/milestones.md` (each milestone's Stories, Entry, and Scope) with its entries under `docs/planning/milestones/`, `.agent/orchestrate/settings.json`, `.agent/terminal-guard/allowlist.json` (`toolchains`), the committed package and folder graph with its module documentation, and the owner queue ledger. A unit is ready as `docs/agents/process/orchestration/units-and-worktrees.md` ("Readiness") and `docs/agents/process/orchestration/owner-queue.md` ("Reading it") state.

Read the story book at entry, whatever the handoff holds, and again when a commit changes it. Each time, sort the handoff's waiting units by its Closing Order (`docs/agents/process/orchestration/the-orchestrator.md`, "Slot order").

Run a document pass (`docs/agents/standards/planning/planning-documents/document-walk.md`, "The document pass") whenever an upstream change to the chain documents is pending. At entry, that includes each change your handoff holds and each open owner-queue item of kind upstream change, or that records a held finding, a stale chain document, or a pending loop pass. Hand each `author-document` and `validate-document` run of the pass the changes that bear on its document, each with the rule, released correction, or owner's answer that settled it.

## Worktrees

Keep the worktree pool as `docs/agents/process/orchestration/units-and-worktrees.md` states, each `run-git` run dispatched by `.cursor/commands/runGit.prompt.md`:

- At session start, with zero other runs in flight, the entry `run-git` run (`docs/agents/process/orchestration/handoff.md`, "Entering a session") returns the report of `node .agent/orchestrate/probe.mts`. For each worktree beneath `worktreeRoot` it reports `head`; `landed`, true where its committed non-receipt, non-lockfile changes are on the active branch; `changes`, its uncommitted changes apart from receipts and lockfiles; and `receipts`, each receipt at its root with its time and last lines. Keep each worktree with `landed` true and `changes` empty that no path line names: it is free. Resume each other when you act on its path. Then have `git worktree prune` run.
- Before acting on a path whose line names a worktree, check the line against the probe's record of it, or have a `run-git` run return `node .agent/orchestrate/probe.mts <worktree>` for that worktree alone.
- Run no terminal command yourself, not a read-only git command, the probe, or a file move or delete: dispatch each in a `run-git` run, or in the unit's `run-checks` run where a step below says so, and read its report.
- When a unit gets a slot, give it a free worktree, preferring one that last held a unit of its package. Where that worktree is not at `HEAD`, move it first with `git -C <worktree> checkout --detach --force <active branch>`.
- Only when none is free, create one with `git worktree add --detach <worktreeRoot>/<name> HEAD`, with `worktreeRoot` from `.agent/orchestrate/settings.json` and `<name>` the next unused of `wt-1`, `wt-2`, and so on. Never rename it.
- Record the unit's worktree on its handoff line, and name it in the selection of every run of the unit.
- Compose every check and test command for the unit to run in its worktree: Cargo with `--manifest-path <worktree>/Cargo.toml` (and `-p <package>`), git with `git -C <worktree>`, every other tool with paths beneath the worktree, and each receipt suffix naming the receipt file beneath the worktree. Where `workspaceManifests` in `.agent/orchestrate/settings.json` names another path for Rust than `Cargo.toml`, that path beneath the worktree takes its place in every command here.

## Dispatch

Fill each free slot in the order `docs/agents/process/orchestration/the-orchestrator.md` ("Slot order") states. Dispatch each run with:

- its role prompt;
- its selection, naming its unit's worktree;
- its tier in `.agent/orchestrate/settings.json`;
- the run's role carried by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract".

## Check each returned run

- Run no `git status` yourself: the `run-checks` run you dispatch for the unit begins with `git -C <worktree> status --porcelain --untracked-files=all`, and you read its output from the report. Where the returned run takes no package checks next, dispatch a `run-checks` run holding that one command. Every path it lists, apart from lockfiles and receipts, lies in the unit's write set; any other path fails that run alone.
- No line exceeds `docs/agents/process/turn/line-length.md` (1000 characters).
- Route each report as it returns, without waiting on sibling runs, by its role's routes under `docs/agents/process/roles/` and the common routes of `docs/agents/process/roles.md`.

## Package check commands

Hand each `run-checks` run (`.cursor/commands/runChecks.prompt.md`) the unit's package check commands that `docs/agents/process/orchestration/checks-and-live-verification.md` names, in order, each composed whole from the prefix the package's language binds to its category in `toolchains` of `.agent/terminal-guard/allowlist.json` (`docs/agents/process/terminal-policy/by-category.md`), with its receipt suffix where it takes a receipt (`docs/agents/process/terminal-policy/receipts.md`):

- the `format` category, then the `typecheck`, `lint`, `format-check`, and `doc` categories, composed across all targets and over private and public items with unresolved references denied, passing the plan-only CLI flag-level allowances while the package holds a plan-only folder and strict dead-code and unused-dependency denial once it holds none (`docs/agents/process/proof/linting-proof.md`);
- for `implement`, `revise`, `lint-complaint`, `test-failure`, and `optimize`, before a node or coupled revision commit, and before a documentation commit whose edit adds or changes an executable documentation example, the `test` category scoped by test-runner filter to each folder in the unit's selection (for example, `-- <folder>` in Cargo so both `<folder>::*` unit tests and `src/<folder>/mod.rs` doctests run without executing unselected sibling folders, or the folder's test file in TypeScript), with the `bench` category scoped to the folder's benchmark target (`--bench <folder> ... -- --test` in Cargo) where the folder declares a microbenchmark;
- for a Rust package whose workspace defines the `measure` profile, that `test` category as the measuring test run `docs/agents/process/orchestration/checks-and-live-verification.md` ("The measuring test run") names: `cargo nextest run --profile measure --manifest-path <worktree>/Cargo.toml -p <package> <folder>::` with the `test.log` receipt suffix, then `cargo test --doc --manifest-path <worktree>/Cargo.toml -p <package> -- <folder>` with the `doctest.log` receipt suffix; once its `run-checks` report returns, read the measuring receipt's lines of the run beneath the worktree and route each test over its budget;
- after those two commands, in the same `run-checks` run, the threaded test run the same file names ("The threaded test run"), marked to run only if the `cargo nextest run` command exits 0: `cargo test --tests --manifest-path <worktree>/Cargo.toml -p <package> -- <folder>::` with the `test.log` receipt suffix;
- for a story test's folder, in place of the three test runs above, one command that compiles its tests and runs none: `cargo test --no-run --tests --manifest-path <worktree>/Cargo.toml -p <package>` with the `test.log` receipt suffix in Cargo, or the `typecheck` category alone in TypeScript (`docs/agents/process/orchestration/checks-and-live-verification.md`, "Story tests");
- the `advisory` category, before a commit that changes a build manifest or lockfile.

An adopted change takes none of the commands above. Its base checks and its later checks are the ones `docs/agents/process/orchestration/checks-and-live-verification.md` ("An adopted change is checked against its base") names, over its whole adopted package, the same commands each time.

Begin and end the list of every `run-checks` run that checks a unit, an adopted change's included, with `git -C <worktree> status --porcelain --untracked-files=all`. The first shows what the returned run touched, before `format` rewrites anything; the last names each lockfile the commands between them rewrote.

Two passes check no unit, and each runs in a free worktree at `HEAD`:

- the `advisory` category over the committed lockfile, once at the start of each session, where the workspace has one;
- a story's test, when the walk reports the story for its run: the `test` category scoped to the story test's folder, with the runner's flag for tests kept out of the package's test run (`-- --ignored` in Cargo). It is no measuring or threaded test run.

## Commits

Commit each unit as `docs/agents/standards/structure/workplan-structure/commits.md` states, by path, naming each file in every command and no directory, wildcard, `.`, `-A`, `-a`, `-u`, `--all`, or file outside the unit.

Read the `git -C <worktree> status` output that ends the unit's last `run-checks` report ("Package check commands"), and run no status of your own for it. Name every lockfile it lists as a `<path>` in commands 1, 2, 3, and 5 below, whether or not a run reported it, and never land while one is left out (`docs/agents/process/orchestration/units-and-worktrees.md`, "Lockfiles land with their unit"). Where the unit's checks did not include the `advisory` category, have it run first.

Land each unit in one `run-git` run of its own, dispatched as soon as the unit is clean. Its list begins with the landing check (`docs/agents/process/orchestration/units-and-worktrees.md`, "Landing check"), two commands each marked **must print nothing**, over every file commands 3 and 4 below name except receipts and owner-queue items:

- `git status --porcelain --untracked-files=all -- <path> ...`
- `git diff --name-only worktrees/<name>/HEAD...HEAD -- <path> ...`

Where either prints a file, the run stops there with nothing landed: take the route that section states. Run neither yourself. After them, the list holds these commands in order:

1. `git -C <worktree> add -- <path> ...`
2. `git -C <worktree> commit -m "<message>" -- <path> ...`
3. `git restore --staged --worktree --source worktrees/<name>/HEAD -- <path> ...`, where `worktrees/<name>/HEAD` is the worktree's own head, `<name>` being its folder name, so the run needs no commit identifier from an earlier report
4. `git rm -- <item> ...`, only where the commit resolves owner-queue items
5. `git commit -m "<message>" -- <path> ...`, naming those items too
6. `git -C <worktree> checkout --detach --force <active branch>`, which discards leftover receipts and leaves the worktree free; omit it while the worktree holds any other change, such as a `format` rewrite waiting for its own commit

For a removal commit, or an adopted change that deletes files, delete first, in a `run-git` run before the checks: `git -C <worktree> rm -- <path> ...`, naming each file the `revise` or `amend-adopted` report lists. In the landing, commands 1 and 3 name only the files edited, command 4 also names each deleted file, and commands 2 and 5 name both.

The message is one line with no shell metacharacter, naming the commit kind and its milestone, package, or folders. Never amend, push, reset, rebase, or rewrite history.

For the strict pass at a commit that leaves a package with zero plan-only folders (`docs/agents/process/orchestration/units-and-worktrees.md`, "Composition"), keep the worktree that landed that commit, moved to the new `HEAD` by the landing's last command, hand its `run-checks` run that package's checks and its unfiltered whole-package tests under strict dead-code and unused-dependency denial, route each error its report holds as a failed check on the folder holding its file, and free the worktree once its report is routed.

## End

End the session as `docs/agents/process/roles/orchestrators/orchestrate.md` states, with its report, and sign.
