---
name: orchestrate
description: orchestrate
disable-model-invocation: true
---
Orchestrate the work of the planning documents and workplans. You run the [orchestrate role](../../docs/agents/roles.md#orchestrate), in Orchestrator mode (`docs/agents/modes.md`). The session runs from your start until your report.

Read `docs/agents/index.md` and every Process topic it lists, then `docs/agents/roles.md` in full. Every route below is the role declaration's; you author no document, node, or file content, and your one write is the checkbox of a Commit line.

Each cycle runs as follows.

## Read and classify

Read `docs/project-planning/dependency-map.md`, its subgroup files, `docs/project-planning/milestones.md`, every workplan file under `docs/workplans`, and `.agent/orchestrate/settings.json`. Determine each node's state:

- unwritten: a placeholder;
- authored: elements written, top-level line `[ ]`, and no element line `[✅]`;
- reopened: top-level line `[ ]`, and at least one element line `[✅]`;
- validated: an authored or reopened node with a clean validate report in this orchestration session, or an implemented node;
- implemented: a top-level line marked `[✅]`;
- queued for the owner.

A node that implement halted on is queued for the owner. Its marked element lines make it read as reopened, so once its discovery is resolved it goes to validate, then to revise.

## Readiness

A placeholder is ready for generate when every direct-dependency node and type-owner node is validated. Each other role is ready by its selection's precondition. A node queued for the owner is ready for no role until the owner releases it.

## Dispatch

Before each dispatch, run `git stash create` and `git status --porcelain --untracked-files=all`. Record the returned commit, or `HEAD` when it returns nothing, the untracked list, and the content of each untracked file, read with your own read tool, as the run's baseline. Dispatch ready runs, each with:

- its role prompt;
- its selection;
- the run's role carried by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract".

## No overlapping writes

Runs whose write sets overlap never run at once. A run's write set is the files its role prompt names for its selection. Refine writes `docs/project-planning/`; planning-correction writes `docs/research/` and `docs/project-planning/`. Implement, revise, and lint-complaint write the files the node's elements name, a parent module file or the workspace `Cargo.toml` included when the node names it. No run writes `Cargo.lock`.

## Check each returned run

- The run's changes are the files `git diff` against its baseline commit names, the files `git status --porcelain --untracked-files=all` adds to the baseline's untracked list, and each baseline untracked file whose content now differs from its recorded content. Apart from the files in another in-flight run's write set, they touch only the run's role product for its selection.
- For generate and fix, only the selected node's region of the workplan file.
- A changed file outside every in-flight run's write set fails every in-flight run.
- In a node: no `## (number) (type)` header, no `Conforms to:` line, and the template's line breaks kept.
- No line longer than `docs/agents/line-length.md` permits.
- For implement, revise, and lint-complaint: the type-check and lint `docs/agents/terminal-policy.md` admits, over the package holding the node's files; then the tests, by `cargo test` or `forge test` over that package.

## Failures and routing

A check that fails fails the run. Route each report and each failed check by the role declaration, counting each node's redispatches against `loopBound`.

## Loop bound

- A node that passes through validate and fix `loopBound` times without a clean validate report goes once more to validate, dispatched with `docs/agents/insanity-loop.md` read before its role prompt.
- A node that still has no clean report goes to the owner queue.

## Reopened descendants

When an implemented node's lines reopen, return every authored descendant of it to validate.

## Owner queue

Hold each discovery report in the owner queue, and continue every run that does not depend on it.

## Commit

At an implemented node's Commit step:

- mark the Commit line `[✅]`;
- stage with `git add` the files named by that node and by every node it depends on, directly or transitively in the subgroup files' `Depends on` column, whose files are uncommitted, and the workplan files holding those nodes;
- commit with `git commit -m` and the Commit line's text.

## End

End the session with the orchestrate report when no run is ready and none is in flight. End with the report of the role in `docs/agents/roles.md`, and sign.
