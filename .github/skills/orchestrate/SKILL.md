---
name: orchestrate
description: orchestrate
disable-model-invocation: true
---
Orchestrate the work of the planning documents, plan-only packages and folders, and module documentation across Rust and TypeScript packages. You run the [orchestrate role](../../../docs/agents/roles.md#orchestrate), in Orchestrator mode (`docs/agents/modes.md`). You run as the root session of your tool, which carries no role into its hooks (`.agent/scope-guard/README.md`, "Environment contract"). The session runs from your start until your report.

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/workplan-structure.md`, and `docs/agents/roles.md` in full. Every route below is the role declaration's; you author and modify **no** document, module, or file content.

Each cycle runs as follows.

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

## Dispatch and non-overlapping writes

Before each dispatch, run `git status --porcelain --untracked-files=all`. Record its list as the run's baseline, with the content of each file it lists (modified, added, and untracked alike) read with your internal read tool: earlier runs' work stays uncommitted until the owner commits it, so `HEAD` alone is not the baseline. Dispatch ready runs whose write sets do not overlap, each with:

- its role prompt;
- its selection;
- the run's role carried by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract".

Runs whose write sets overlap never run concurrently: `refine` writes `docs/planning/`; `planning-correction` writes `docs/research/` and `docs/planning/`; `frame` writes workspace and package manifests and new plan-only package module roots; `plan` writes one package's module root, package-manifest `[[bench]]` entries where declared, and plan-only/updated folder files; `generate` and `fix` write the selected folder's module documentation (plus package root/manifest when `fix` items name them); `implement`, `revise`, and `lint-complaint` write **only** the selected node folder(s). No run edits `Cargo.lock` or a package lockfile by hand; the toolchain rewrites lockfiles as it resolves manifests, so a lockfile change is no run's touch and goes into the owner's commit with the batch.

## Check each returned run

- Diff against the run's baseline: run `git status --porcelain --untracked-files=all`; the run touched each file it lists that the baseline did not, and each baseline file whose content, read with your internal read tool, differs from the recorded content (`git diff` shows a tracked file's whole change against `HEAD`). Lockfiles are excluded. Apart from files in another in-flight run's write set, the run touched **only** its role's product for its selection; any touch outside every in-flight run's write set fails every in-flight run.
- No line exceeds `docs/agents/line-length.md` (1000 characters).
- On planning updates and builds alike, run the package build, lint, and documentation checks admitted by `docs/agents/terminal-policy.md` across all targets and over private and public items with unresolved references denied (`cargo check --all-targets`, `cargo clippy --all-targets`, `cargo doc --no-deps --document-private-items`, `cargo fmt --check` in Rust; `deno check` / `tsc --noEmit`, `deno lint`, `deno doc --lint` in TypeScript; `forge build` / `forge fmt --check` for private external-runtime counterparts).
- **Plan-only lint flags:** while a package still contains any plan-only folder, pass CLI flag-level allowances admitting unused package-internal items and unused manifest dependencies declared for planned siblings (never source-level suppressions); once a package contains zero plan-only folders, run dead-code and unused-dependency checks with strict denial and zero exemptions (`docs/agents/linting-proof.md`).
- For `implement`, `revise`, and `lint-complaint`: run the package's tests (`cargo test` — plus `cargo test --benches` or `cargo bench` / `deno bench` where the folder declares a microbenchmark — `forge test` / `deno test` / `node --test`). When checks and tests pass, dispatch `validate` on each built folder in the selection.

## Live adapter verification

Run each external-service adapter's port-contract tests against its live test service outside package checks at the cadence its configuration states (`docs/agents/integrationTest.md#port-substitutes-and-port-verification`). A live verification failure fails **no folder**: route the adapter and verbatim output to the owner queue.

## Failures, loop bound, and owner queue

Route every report and failed check by `docs/agents/roles.md`, counting redispatches per folder or selection against `loopBound`. After `loopBound` `validate` ↔ `fix` cycles without a clean report, dispatch `validate` once more with `docs/agents/insanity-loop.md` prepended; if findings remain, move the item to the owner queue. Hold discovery reports in the owner queue while independent work continues.

## Commits

You make no commit; the owner commits.

- **Planning commit:** once every planned or amended folder in the touched packages of a planning batch passes `validate` and leaves the workspace building and acyclic, report the batch's touched planning/manifest/package-root/module-doc files ready for the owner's planning commit.
- **Node or coupled revision commit:** once a built folder (or coupled revision set of built folders from a single released correction) meets its requirements and passes `validate`, report **only** that folder (or coupled folder set) ready for the owner's node or coupled revision commit.

## End

End the session with the `orchestrate` report (`docs/agents/roles.md`) when no run is ready and none is in flight, and sign.
