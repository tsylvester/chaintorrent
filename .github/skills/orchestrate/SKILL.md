---
name: orchestrate
description: orchestrate
disable-model-invocation: true
---
Orchestrate the work of the planning documents, plan-only packages and folders, and module documentation across Rust and TypeScript packages. You run the [orchestrate role](../../../docs/agents/process/roles/orchestrators/orchestrate.md), in Orchestrator mode (`docs/agents/process/modes.md`). You run as the root session of your tool, which carries no role into its hooks (`.agent/scope-guard/README.md`, "Environment contract"). The session runs from your start until your report. Only the owner starts it; a complete chain of planning documents is never an instruction to begin (`docs/agents/process/orchestration/planning-building-line.md`).

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/standards/structure/workplan-structure.md`, and `docs/agents/process/roles.md` with every role file it lists, in full. Every route below is the role declaration's; you author and modify **no** document, module, or file content.

The build is a DAG of units (`docs/agents/process/orchestration/units-and-worktrees.md`). A unit is ready when its own predecessors have reached the stage its role's selection needs, and nothing else holds it. The session is one continuous turn that never waits on a single run: dispatch every ready unit at once, each in its own worktree; as each run returns, check it in its worktree, route its report, commit its unit once clean, re-evaluate readiness, and dispatch whatever has become ready while every other run stays in flight. A returned run, a commit, a failure loop, or an item queued for the owner never stops the session; it ends only as "End" states.

## Function calls under a Gemini model

Under a Gemini model, each function call you emit carries a thought signature, and the model's API rejects any request whose active turn holds a function call without one (`400 INVALID_ARGUMENT`, "Function call is missing a thought_signature in functionCall parts", naming `read_agent` and its position). When the root session ends its response and becomes idle while background runs are in flight, the GitHub Copilot host wakes the idle session on subagent completion by injecting a host-fabricated, unsigned `read_agent` call before invoking the model, terminating the turn once retries fail.

- **Never end your response while any background run is in flight.** Superseding any tool-description hint to stop your response and wait for notifications, keep your single orchestration turn open continuously until "End" so the host never performs an idle wake-up.
- **Poll concurrent background runs with parallel bounded-timeout `read_agent` batches.** Whenever multiple runs can execute or cascade concurrently (or another background run is already in flight), dispatch ready runs with `mode: "background"`. After finishing any immediate local check, routing, or commit work, poll every currently running `agent_id` together in one parallel `read_agent` batch with `wait: true` and `timeout` set to `pollTimeoutSeconds` in `.agent/orchestrate/settings.json`, so Gemini signs every call and all waits run concurrently.
- **Cascade each completed run on pickup.** Whenever a polled run returns `idle` or `completed`, immediately check it, route its report, commit its unit once clean, and dispatch newly ready units while still-`running` runs continue uninterrupted into the next parallel `read_agent` batch (`wait: true`, the same `timeout`), emitting a brief one-line progress update at least once every eight tool batches.
- **Use `mode: "sync"` for a lone bottleneck run.** When only one unit is ready and zero runs are in flight, dispatch its run with `mode: "sync"` so its report returns directly inside the signed `task` response the moment it finishes, with zero poll ticks and zero `read_agent` calls.

## Readiness

Re-evaluate readiness as each run returns and as each commit lands, over the main checkout, which holds only committed work. Perform the walk directly (`docs/agents/standards/structure/workplan-structure/walk.md`) — no script, command, stored state, marker, or checkbox performs it:

- Read `docs/planning/dependency-map.md`, its subgroup files, `docs/planning/milestones.md`, `.agent/orchestrate/settings.json`, and the committed package and folder graph with its module documentation (`Requirements:` tags, cross-references, and branch contracts).
- Walk dependencies first. Reject as a defect any package or folder cycle, and any function-holding folder whose committed module documentation declares `Requirements:` tags and zero branch tags.
- A folder is **declared** when its committed module root holds only its cross-references, **documented** when its module documentation is committed with its `Requirements:` tags and branch contract, and **done** when it is committed and meets its requirements: its package builds, its tests and private+public documentation check pass (unresolved cross-references denied), and the structured `Covers:` headers of its unit tests and executable documentation examples match every current requirement tag and every current branch tag (including `@vN` revisions) declared in its module documentation.
- Report every documented folder that is **not done** while every folder it depends on is done:
  - a plan-only folder (obligations declared, no implementation or tests yet) → ready for `implement`;
  - a built folder (or coupled correction set of built folders) with unmet or `@vN`-updated requirement or branch tags → ready for `revise`.
- Each other role (`refine`, `frame`, `plan`, `generate`, `validate`, `fix`, `correction`, `planning-correction`) is ready for a selection when that selection's precondition in its role file under `docs/agents/process/roles/` holds over the committed graph. An item queued for the owner is ready for no role until the owner releases it, and holds only its own unit and the units that depend on it.

## Worktrees

Each unit works in its own worktree (`docs/agents/process/orchestration/units-and-worktrees.md`):

- At session start (when zero runs are in flight), run `git worktree prune` and `git worktree list --porcelain`, and remove (`git worktree remove --force <worktree>`) any worktree beneath `worktreeRoot` that holds no uncommitted non-receipt, non-lockfile changes (`git -C <worktree> status --porcelain --untracked-files=all`) and whose committed non-receipt changes are already on the active branch (`git merge-base --is-ancestor <worktree_head> HEAD`, or every non-receipt, non-lockfile path in `git diff --name-only HEAD...<worktree_head>` has an empty `git diff <worktree_head> HEAD -- <path>`), keeping worktrees with unlanded changes in the active working set.
- Create it at the unit's dispatch: `git worktree add --detach <worktreeRoot>/<unit> HEAD`, with `worktreeRoot` from `.agent/orchestrate/settings.json` and `<unit>` one path segment naming the unit's package and folder, or its milestone, package, or document.
- Name it in the selection of every run of the unit. A planned or amended folder's `generate`, `validate`, and `fix` runs share its worktree; a built folder's `implement` or `revise`, `lint-complaint`, `test-failure`, `fix` additions, and `validate` runs share its worktree; a detached (`docs/agents/process/orchestration/detached.md`) unit's run and the `validate` runs its route names share its worktree; a `frame`, `plan`, `refine`, `correction`, or `planning-correction` run has its own.
- Run every check and test for the unit in its worktree: Cargo with `--manifest-path <worktree>/Cargo.toml` (and `-p <package>`), git with `git -C <worktree>`, every other tool with paths beneath the worktree, and each receipt suffix naming the receipt file beneath the worktree.
- Remove it with `git worktree remove --force <worktree>` once the unit's commit lands in the main checkout, or once the unit closes with no commit. A unit held in the owner queue keeps its worktree until the owner releases it.

## Dispatch in parallel

Dispatch every ready unit whose write set shares no file with any in-flight unit's, together in the background (or with `mode: "sync"` when only one unit is ready and zero runs are in flight), so that no ready unit waits on another: every documented plan-only folder the walk reports goes to `implement` at once; every package a returned `refine` run's milestone needs goes to `frame` at once; every package whose frame commit lands goes to `plan` at once; every folder a plan commit declares goes to `generate` as soon as its cross-referenced folders are documented; every folder a route names goes to its role at once. Readiness is judged per unit, whatever else is in flight. While background runs are in flight, keep the turn open and poll them as "Function calls under a Gemini model" states, so each completed run cascades without waiting on slower siblings.

Dispatch each run with:

- its role prompt;
- its selection, naming its unit's worktree;
- the run's role carried by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract".

A unit's write set is the files its role's product names for its selection, held from its dispatch until its commit lands. Units whose write sets share a file never run concurrently. The files units share are a package's module root (`plan`, and `fix` items naming it), the root workspace manifest (`frame` registering a package), a package build manifest and the lockfile the toolchain rewrites from every manifest (`frame`, and `fix` items naming a manifest), and each planning document (`refine`, `correction` on a planning document, `planning-correction`). `generate`, `fix`, `implement`, `revise`, `lint-complaint`, and `test-failure` otherwise write only their unit's folder, so no two folder units share a file. No run edits a lockfile by hand, and a receipt is no run's touch.

## Check each returned run

- Run `git -C <worktree> status --porcelain --untracked-files=all`. Every path it lists, apart from lockfiles and receipts, lies in the unit's write set; any other path fails that run alone.
- Run `git status --porcelain --untracked-files=all` in the main checkout. It lists nothing; a listed path is a write outside its worktree: route it to the owner queue with the runs returned since the main checkout was last clean.
- No line exceeds `docs/agents/process/turn/line-length.md` (1000 characters).
- Route each report as it returns, without waiting on sibling runs (each role's file under `docs/agents/process/roles/`): a returned `generate` run dispatches `validate` on its folder in its worktree, and a returned `fix` run dispatches `validate` as `docs/agents/process/roles/planning/fix.md` routes it; a `validate` finding dispatches `fix`, `revise`, or `planning-correction`, and a detached finding or addition (`docs/agents/process/orchestration/detached.md`) dispatches its route as a unit of its own once the commit of the unit that reported it lands, or once that unit closes with no commit; a clean `validate` readies its unit's commit.
- **Package checks per unit, in its worktree.** As soon as a unit's run returns, run the package checks below over its package in its worktree: the build, lint, format, and documentation checks for a `frame`, `plan`, `generate`, `fix`, or `correction` run, and those checks and the package's tests for `implement`, `revise`, `lint-complaint`, and `test-failure`. Route each error in a file of the unit's write set to the run's role by its role file under `docs/agents/process/roles/`, and each other error as an error in another folder, as the run's role routes it.
- **Package check commands and receipts.** Run each command that takes a receipt with its receipt suffix (`docs/agents/process/terminal-policy/receipts.md`). Run the package build, lint, format, and documentation checks admitted by `docs/agents/process/terminal-policy.md` across all targets and over private and public items with unresolved references denied (`cargo check --all-targets`, `cargo clippy --all-targets`, `cargo doc --no-deps --document-private-items`, `cargo fmt --check` in Rust; `deno check` / `tsc --noEmit`, `deno lint`, `deno doc --lint` in TypeScript; `forge build` / `forge fmt --check` for private external-runtime counterparts), plus `cargo test` / `deno test` / `forge test` before any frame, plan, documentation, node, or coupled revision commit.
- **Plan-only lint flags:** while a package still contains any plan-only folder, pass CLI flag-level allowances admitting unused package-internal items and unused manifest dependencies declared for planned siblings (never source-level suppressions); once a package contains zero plan-only folders, run dead-code and unused-dependency checks with strict denial and zero exemptions (`docs/agents/process/proof/linting-proof.md`).
- For `implement`, `revise`, `lint-complaint`, and `test-failure`, run the package's tests in the unit's worktree (`cargo test` — plus `cargo test --benches` or `cargo bench` / `deno bench` where the folder declares a microbenchmark — `forge test` / `deno test` / `node --test`). When checks and tests pass and no `fix` or `planning-correction` run on an addition the unit stated that is not detached is pending or in flight, dispatch `validate` on each built folder of the unit in its worktree.

## Live adapter verification

Run each external-service adapter's port-contract tests against its live test service outside package checks at the cadence its configuration states (`docs/agents/standards/testing/scopes/integration/port-verification.md`). A live verification failure fails **no folder**: route the adapter and verbatim output to the owner queue.

## Failures, loop bound, and owner queue

Route every report and failed check by each role's file under `docs/agents/process/roles/`, counting redispatches per unit against `loopBound`. A failure holds only its own unit and the units that depend on it: its `lint-complaint`, `test-failure`, `revise`, `fix`, or `correction` runs proceed alongside every other ready unit. After `loopBound` `validate` ↔ `fix` cycles without a clean report, dispatch `validate` once more with `docs/agents/process/turn/insanity-loop.md` prepended; if findings remain, move the unit to the owner queue. Hold discovery reports in the owner queue while independent units continue.

## Commits

Commit each unit as soon as it is clean, then re-evaluate readiness: its dependents become ready. A unit is clean when every check under "Check each returned run" passes in its worktree with no error and no warning, including the format, lint, type, and test checks (`cargo fmt --check`, `cargo clippy --all-targets`, `cargo check --all-targets`, and `cargo test` in Rust; `deno lint`, `deno check` / `tsc --noEmit`, and `deno test` in TypeScript; `forge fmt --check`, `forge build`, and `forge test` for external-runtime counterparts), and, where its role routes to `validate`, `validate` reports every folder in it complete, correct, and compliant.

- **Frame commit:** the files one `frame` run touched, once its package checks pass.
- **Plan commit:** the files one `plan` run touched, once its package checks pass.
- **Planning-document commit:** the planning documents one `refine`, `correction`, or `planning-correction` run edited, once its diff and line-length checks pass.
- **Documentation commit:** one planned or amended folder's module documentation (or the module documentation a detached (`docs/agents/process/orchestration/detached.md`) fix edited on a built folder, or the folders, package roots, and build manifests one released correction updated), once each folder passes `validate` and its package checks pass.
- **Node commit:** the files of one built folder, once it meets its requirements and passes `validate`.
- **Coupled revision commit:** the files of the built folders a single released correction revised together, once every affected package meets its requirements and the folders pass `validate`.

A commit holds only the files the unit's runs touched in its worktree, each lockfile the toolchain rewrote while resolving the unit's manifests, and the receipts of the checks that proved the unit. Commit it by path, naming each file in every command and no directory, wildcard, `.`, `-A`, `-a`, `-u`, `--all`, or file outside the unit:

- in the worktree: `git -C <worktree> add -- <path> ...`, then `git -C <worktree> commit -m "<message>" -- <path> ...`, reading the commit's identifier from its output;
- in the main checkout: `git restore --staged --worktree --source <commit> -- <path> ...`, then `git commit -m "<message>" -- <path> ...`.

The message is one line with no shell metacharacter, naming the commit kind and its milestone, package, or folders. Never amend, push, reset, rebase, or rewrite history. A unit whose checks do not all pass clean is not committed: route its failures.

When a commit leaves its package with zero plan-only folders, create a worktree at the new `HEAD`, run that package's checks and tests there with strict dead-code and unused-dependency denial, route each error as a failed check on the folder holding its file, and remove the worktree (`git worktree remove --force <worktree>`) once they pass.

## End

End the session with the `orchestrate` report (`docs/agents/process/roles/orchestrators/orchestrate.md`) when no unit is ready and no run is in flight, or when your harness tells you to wrap up, and sign. Report each commit made, with its files and checks, and the owner queue, each item with what it waits on.
