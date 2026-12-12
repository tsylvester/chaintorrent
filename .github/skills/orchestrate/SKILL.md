---
name: orchestrate
description: orchestrate
disable-model-invocation: true
---
Orchestrate the work of the planning documents, plan-only packages and folders, and module documentation across Rust and TypeScript packages. You run the [orchestrate role](../../../docs/agents/roles.md#orchestrate), in Orchestrator mode (`docs/agents/modes.md`). You run as the root session of your tool, which carries no role into its hooks (`.agent/scope-guard/README.md`, "Environment contract"). The session runs from your start until your report. Only the owner starts it; a complete chain of planning documents is never an instruction to begin (`docs/agents/orchestration.md`, "The line between planning and building").

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/workplan-structure.md`, and `docs/agents/roles.md` in full. Every route below is the role declaration's; you author and modify **no** document, module, or file content.

The session is one continuous turn that never waits on a single run. Walk, and dispatch every ready run at once. As each run returns, check its diff and route its report immediately: documentation and review routes cascade per returned selection without waiting on sibling runs, and package checks (plus tests on build runs) run per touched package as soon as no in-flight run is writing to that package, committing each clean set, walking again, and dispatching whatever has become ready while other runs stay in flight. A returned run, a commit, a failure loop, or an item queued for the owner never stops the session; it ends only as "End" states.

## Function calls under a Gemini model

Under a Gemini model, each function call you emit carries a thought signature, and the model's API rejects any request whose active turn holds a function call without one (`400 INVALID_ARGUMENT`, "Function call is missing a thought_signature in functionCall parts", naming `read_agent` and its position). When the root session ends its response and becomes idle while background runs are in flight, the GitHub Copilot host wakes the idle session on subagent completion by injecting a host-fabricated, unsigned `read_agent` call before invoking the model, terminating the turn once retries fail.

- **Never end your response while any background run is in flight.** Superseding any tool-description hint to stop your response and wait for notifications, keep your single orchestration turn open continuously until "End" so the host never performs an idle wake-up.
- **Poll concurrent background runs with parallel bounded-timeout `read_agent` batches.** Whenever multiple non-overlapping runs can execute or cascade concurrently (or another background run is already in flight), dispatch ready runs with `mode: "background"`. After finishing any immediate local diff, routing, or check work, poll every currently running `agent_id` together in one parallel `read_agent` batch with `wait: true` and `timeout: 60` so Gemini signs every call and all waits run concurrently.
- **Cascade each completed run on pickup.** Whenever a polled run returns `idle` or `completed`, immediately check its diff, route its report, and dispatch newly ready runs while still-`running` runs continue uninterrupted into the next parallel `read_agent` (`wait: true, timeout: 60`) batch, emitting a brief one-line progress update at least once every eight tool batches.
- **Use `mode: "sync"` for a lone bottleneck run.** When only one run is ready and zero other runs are in flight, dispatch that single run with `mode: "sync"` so its report returns directly inside the signed `task` response the moment it finishes, with zero poll ticks and zero `read_agent` calls.

## The walk

Perform the walk directly (`docs/agents/workplan-structure.md#walk`) — no script, command, stored state, marker, or checkbox performs it:

- Read `docs/planning/dependency-map.md`, its subgroup files, `docs/planning/milestones.md`, `.agent/orchestrate/settings.json`, and the committed package and folder graph with its module documentation (`Requirements:` tags, cross-references, and branch contracts).
- Walk dependencies first. Reject as a defect any package or folder cycle, any folder whose module documentation declares zero `Requirements:` tags, and any folder holding a function that declares zero branch tags.
- A folder is **done** when it is committed and meets its requirements: its package builds, its tests and private+public documentation check pass (unresolved cross-references denied), and the structured `Covers:` headers of its unit tests and executable documentation examples match every current requirement tag and every current branch tag (including `@vN` revisions) declared in its module documentation.
- Report every folder that is **not done** while every folder it depends on is done:
  - a plan-only folder (obligations declared, no implementation or tests yet) → ready for `implement`;
  - a built folder (or coupled correction set of built folders) with unmet or `@vN`-updated requirement or branch tags → ready for `revise`.

## Readiness for planning roles

Each planning role (`refine`, `frame`, `plan`, `generate`, `validate`, `fix`, `correction`, `planning-correction`) is ready when its selection's precondition in `docs/agents/roles.md` holds. Any item queued for the owner is ready for no role until the owner releases it.

## Dispatch in parallel

Dispatch every ready run whose write set overlaps no in-flight run's write set, together in the background (or with `mode: "sync"` when only one run is ready and zero other runs are in flight), so that no ready run waits on another: every plan-only folder the walk reports goes to `implement` at once; every package a returned `frame` run names goes to `plan` at once; every folder a returned `plan` run declares goes to `generate` at once; every folder a route names goes to its role at once. Readiness is judged per selection: a run is ready when its own precondition holds, whatever else is in flight. While background runs are in flight, keep the turn open and poll them concurrently as "Function calls under a Gemini model" states so each completed run cascades immediately without waiting on slower siblings.

Before each dispatch, run `git status --porcelain --untracked-files=all`. Record its list as the baseline for the runs being dispatched, reading the content of each listed file outside any already-in-flight run's write set (modified, added, and untracked alike, excluding lockfiles and receipts) with your internal read tool while preserving each in-flight run's own baseline: work not yet committed stays in the working tree, so `HEAD` alone is not the baseline. Dispatch each run with:

- its role prompt;
- its selection;
- the run's role carried by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract".

Runs whose write sets overlap never run concurrently: `refine` writes `docs/planning/`; `planning-correction` writes `docs/research/` and `docs/planning/`; `frame` writes workspace and package manifests and new plan-only package module roots; `plan` writes one package's module root, package-manifest `[[bench]]` entries where declared, and plan-only/updated folder files; `generate` and `fix` write the selected folder's module documentation (plus package root/manifest when `fix` items name them); `implement`, `revise`, and `lint-complaint` write **only** the selected node folder(s). No run edits `Cargo.lock` or a package lockfile by hand; the toolchain rewrites lockfiles as it resolves manifests, so a lockfile change is no run's touch and goes into the commit of the set whose manifests the toolchain resolved. Each command that takes a receipt writes it at the repository root (`docs/agents/linting-proof.md#work-receipts`), so a receipt is no run's touch either.

## Check each returned run

- Diff against the run's baseline: run `git status --porcelain --untracked-files=all`; the run touched each file it lists that the baseline did not, and each baseline file whose content, read with your internal read tool, differs from the recorded content (`git diff` shows a tracked file's whole change against `HEAD`). Lockfiles and receipts are excluded. Apart from files in another in-flight run's write set, the run touched **only** its role's product for its selection; any touch outside every in-flight run's write set fails every in-flight run.
- No line exceeds `docs/agents/line-length.md` (1000 characters).
- **Route documentation and review steps immediately per returned selection.** Once a returned `refine`, `planning-correction`, `frame`, `plan`, `generate`, `validate`, `fix`, `test-failure`, or `correction` run passes its diff and line-length checks, route its report immediately without waiting on sibling runs or running mid-cascade package checks: a returned `generate` run dispatches `validate` on that folder; a `validate` finding dispatches `fix`, `revise`, or `planning-correction`; and a clean `validate` on a planned or amended folder immediately unlocks `generate` on any dependent folder whose cross-referenced folders are now all validated.
- **Run package checks per quiescent touched package, never per global dispatch wave or once per run.** A touched package is **quiescent** when no in-flight run's write set touches that package or root workspace manifests. Run the package checks below once over each quiescent touched package — scoping commands to that package (such as `-p <package>` in Cargo) whenever other workspace packages have writers in flight — as soon as one or more `implement`, `revise`, or `lint-complaint` runs in that package have returned and the package is quiescent, or once every planned or amended folder in a planning batch's touched packages has passed `validate` and those packages are quiescent ahead of the batch's planning commit.
- **Package check commands and receipts.** Run each command that takes a receipt with its receipt suffix (`docs/agents/terminal-policy.md#receipt-suffix`), routing each error to the run whose write set holds its file. Across planning batches and builds alike, run the package build, lint, format, and documentation checks admitted by `docs/agents/terminal-policy.md` across all targets and over private and public items with unresolved references denied (`cargo check --all-targets`, `cargo clippy --all-targets`, `cargo doc --no-deps --document-private-items`, `cargo fmt --check` in Rust; `deno check` / `tsc --noEmit`, `deno lint`, `deno doc --lint` in TypeScript; `forge build` / `forge fmt --check` for private external-runtime counterparts), plus `cargo test` / `deno test` / `forge test` before any planning, node, or coupled revision commit.
- **Plan-only lint flags:** while a package still contains any plan-only folder, pass CLI flag-level allowances admitting unused package-internal items and unused manifest dependencies declared for planned siblings (never source-level suppressions); once a package contains zero plan-only folders, run dead-code and unused-dependency checks with strict denial and zero exemptions (`docs/agents/linting-proof.md`).
- For `implement`, `revise`, and `lint-complaint`, in that quiescent package's single pass: run the package's tests (`cargo test` — plus `cargo test --benches` or `cargo bench` / `deno bench` where a touched folder declares a microbenchmark — `forge test` / `deno test` / `node --test`). When checks and tests pass, dispatch `validate` on each built folder tested in that pass; if another package's check pass overwrites the global root receipts before that folder's node commit, refresh that quiescent package's receipted pass before staging.
- A check error located in a folder another in-flight run is writing is not the returned run's failure: hold the returned run's check until that run returns, then run it again.

## Live adapter verification

Run each external-service adapter's port-contract tests against its live test service outside package checks at the cadence its configuration states (`docs/agents/integrationTest.md#port-substitutes-and-port-verification`). A live verification failure fails **no folder**: route the adapter and verbatim output to the owner queue.

## Failures, loop bound, and owner queue

Route every report and failed check by `docs/agents/roles.md`, counting redispatches per folder or selection against `loopBound`. A failure holds only its own selection and the work that depends on it: its `lint-complaint`, `test-failure`, `revise`, `fix`, or `correction` runs proceed alongside every other ready run. After `loopBound` `validate` ↔ `fix` cycles without a clean report, dispatch `validate` once more with `docs/agents/insanity-loop.md` prepended; if findings remain, move the item to the owner queue. Hold discovery reports in the owner queue while independent work continues.

## Commits

Commit each set as soon as it is clean, then walk again: its dependents become ready. A set is clean when `validate` reports every folder in it complete, correct, and compliant, and every check under "Check each returned run" passes on each package it touches with no error and no warning, including the format, lint, type, and test checks (`cargo fmt --check`, `cargo clippy --all-targets`, `cargo check --all-targets`, and `cargo test` in Rust; `deno lint`, `deno check` / `tsc --noEmit`, and `deno test` in TypeScript; `forge fmt --check`, `forge build`, and `forge test` for external-runtime counterparts).

- **Planning commit:** the files the runs of a planning batch touched, once every planned or amended folder in the touched packages passes `validate` and the workspace builds and is acyclic.
- **Node commit:** the files of one built folder, once it meets its requirements and passes `validate`.
- **Coupled revision commit:** the files of the built folders a single released correction revised together, once every affected package meets its requirements and the folders pass `validate`.

A set holds only the files your diff checks attributed to the runs whose work it commits, each lockfile the toolchain rewrote while resolving the set's manifests, and the global receipts of the pass that proved the set. Stage and commit the set by path and nothing else: `git add -- <path> ...`, then `git commit -m "<message>" -- <path> ...`, naming each file of the set in both, and no directory, wildcard, `.`, `-A`, `-a`, `-u`, `--all`, or file outside the set. The message is one line with no shell metacharacter, naming the commit kind and its milestone, package, or folders. Never amend, push, reset, rebase, or rewrite history. A set whose checks do not all pass clean is not committed: route its failures.

## End

End the session with the `orchestrate` report (`docs/agents/roles.md`) when no run is ready and none is in flight, or when your harness tells you to wrap up, and sign. Report each commit made, with its files and checks, and the owner queue, each item with what it waits on.
