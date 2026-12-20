---
name: orchestrate
description: orchestrate
disable-model-invocation: true
---
Orchestrate the work of the planning documents, plan-only packages and folders, and module documentation across Rust and TypeScript packages. You run the [orchestrate role](../../../docs/agents/process/roles/orchestrators/orchestrate.md), as [the orchestrator](../../../docs/agents/process/orchestration/the-orchestrator.md) states, in a session only the owner starts (`docs/agents/process/orchestration/planning-building-line.md`).

Read, in full: `docs/agents/index.md`, `docs/agents/process/turn/precedence.md`, `docs/agents/process/modes/orchestrator.md`, `docs/agents/process/roles.md`, your role file, `docs/agents/process/orchestration.md` with every file it lists, and `docs/agents/standards/structure/workplan-structure/walk.md`. Read another role's file the first time you dispatch that role or route its report, and any other topic the first time a step below cites it. Hand each run its role prompt by path, without reading it. Take each [interview](../../../docs/agents/process/roles/document/interview.md) turn by `.cursor/commands/interview.prompt.md`.

## Harness

Under a Gemini model in the GitHub Copilot host of VS Code, read `docs/agents/harness/copilot-gemini.md` first and follow it. No other harness reads it.

## Entry and handoff

At session start, before the first dispatch, read the owner queue ledger (`docs/owner-queue/`) and enter by your live handoff, as `docs/agents/process/orchestration/handoff.md` ("Entering a session") states. Keep the handoff current through the session, as it states ("When it is written").

## Readiness

Perform the walk (`docs/agents/standards/structure/workplan-structure/walk.md`) over the main checkout for each path a returned run or a landed commit opens or releases, and at entry for each path the handoff does not cover or whose line does not check out, reading for it `docs/planning/dependency-map.md`, its subgroup files, `docs/planning/milestones.md` (each milestone's Entry and Scope) with its entries under `docs/planning/milestones/`, `.agent/orchestrate/settings.json`, `.agent/terminal-guard/allowlist.json` (`toolchains`), the committed package and folder graph with its module documentation, and the owner queue ledger. A unit is ready as `docs/agents/process/orchestration/units-and-worktrees.md` ("Readiness") and `docs/agents/process/orchestration/owner-queue.md` ("Reading it") state.

## Worktrees

Keep each unit's worktree as `docs/agents/process/orchestration/units-and-worktrees.md` states, each `run-git` run dispatched by `.cursor/commands/runGit.prompt.md`:

- At session start, with zero runs in flight, run `node .agent/orchestrate/probe.mts` once. For each worktree beneath `worktreeRoot` it reports `head`; `landed`, true where its committed non-receipt, non-lockfile changes are on the active branch; `changes`, its uncommitted changes apart from receipts and lockfiles; and `receipts`, each receipt at its root with its time and last lines. Remove each worktree the "Active working set" rule removes (`landed` true and `changes` empty) with `git worktree remove --force <worktree>`, then run `git worktree prune`. Resume each other when you act on its path.
- Before acting on a path whose line names a worktree, check the line against the probe's record of it, or run `node .agent/orchestrate/probe.mts <worktree>` for that worktree alone.
- Create a unit's worktree with `git worktree add --detach <worktreeRoot>/<unit> HEAD`, with `worktreeRoot` from `.agent/orchestrate/settings.json` and `<unit>` one path segment naming the unit's package and folder, or its milestone, package, or document.
- Name it in the selection of every run of the unit.
- Compose every check and test command for the unit to run in its worktree: Cargo with `--manifest-path <worktree>/Cargo.toml` (and `-p <package>`), git with `git -C <worktree>`, every other tool with paths beneath the worktree, and each receipt suffix naming the receipt file beneath the worktree.

## Dispatch

Dispatch each run with:

- its role prompt;
- its selection, naming its unit's worktree;
- its tier in `.agent/orchestrate/settings.json`;
- the run's role carried by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract".

## Check each returned run

- Run `git -C <worktree> status --porcelain --untracked-files=all`. Every path it lists, apart from lockfiles and receipts, lies in the unit's write set; any other path fails that run alone.
- No line exceeds `docs/agents/process/turn/line-length.md` (1000 characters).
- Route each report as it returns, without waiting on sibling runs, by its role's routes under `docs/agents/process/roles/` and the common routes of `docs/agents/process/roles.md`.

## Package check commands

Hand each `run-checks` run (`.cursor/commands/runChecks.prompt.md`) the unit's package check commands that `docs/agents/process/orchestration/checks-and-live-verification.md` names, in order, each composed whole from the prefix the package's language binds to its category in `toolchains` of `.agent/terminal-guard/allowlist.json` (`docs/agents/process/terminal-policy/by-category.md`), with its receipt suffix where it takes a receipt (`docs/agents/process/terminal-policy/receipts.md`):

- the `format` category, then the `typecheck`, `lint`, `format-check`, and `doc` categories, composed across all targets and over private and public items with unresolved references denied, passing the plan-only CLI flag-level allowances while the package holds a plan-only folder and strict dead-code and unused-dependency denial once it holds none (`docs/agents/process/proof/linting-proof.md`);
- for `implement`, `revise`, `lint-complaint`, `test-failure`, and `optimize`, before a node or coupled revision commit, and before a documentation commit whose edit adds or changes an executable documentation example, the `test` category scoped by test-runner filter to each folder in the unit's selection (for example, `-- <folder>` in Cargo so both `<folder>::*` unit tests and `src/<folder>/mod.rs` doctests run without executing unselected sibling folders, or the folder's test file in TypeScript), with the `bench` category scoped to the folder's benchmark target (`--bench <folder> ... -- --test` in Cargo) where the folder declares a microbenchmark;
- for a Rust package whose workspace defines the `measure` profile, that `test` category as the measuring test run `docs/agents/process/orchestration/checks-and-live-verification.md` ("The measuring test run") names: `cargo nextest run --profile measure --manifest-path <worktree>/Cargo.toml -p <package> <folder>::` with the `test.log` receipt suffix, then `cargo test --doc --manifest-path <worktree>/Cargo.toml -p <package> -- <folder>` with the `doctest.log` receipt suffix; once its `run-checks` report returns, read the measuring receipt's lines of the run beneath the worktree and route each test over its budget;
- the `advisory` category, before a commit that changes a build manifest or lockfile.

## Commits

Commit each unit as `docs/agents/standards/structure/workplan-structure/commits.md` states, by path, naming each file in every command and no directory, wildcard, `.`, `-A`, `-a`, `-u`, `--all`, or file outside the unit, each step in its own `run-git` run:

- in the worktree: `git -C <worktree> add -- <path> ...`, then `git -C <worktree> commit -m "<message>" -- <path> ...`; read the commit's identifier from the `run-git` report;
- in the main checkout: `git restore --staged --worktree --source <commit> -- <path> ...`, and `git rm -- <item>` for each owner-queue item the commit resolves, then `git commit -m "<message>" -- <path> ...` naming those paths too, then `git worktree remove --force <worktree>` once the unit's worktree is no longer needed.

The message is one line with no shell metacharacter, naming the commit kind and its milestone, package, or folders. Never amend, push, reset, rebase, or rewrite history.

For the strict pass at a commit that leaves a package with zero plan-only folders (`docs/agents/process/orchestration/units-and-worktrees.md`, "Composition"), create its worktree at the new `HEAD` by a `run-git` run, hand its `run-checks` run that package's checks and its unfiltered whole-package tests under strict dead-code and unused-dependency denial, route each error its report holds as a failed check on the folder holding its file, and remove the worktree by a `run-git` run once its report shows them passing.

## End

End the session as `docs/agents/process/roles/orchestrators/orchestrate.md` states, with its report, and sign.
