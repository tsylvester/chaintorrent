---
name: dropin
description: dropIn
disable-model-invocation: true
---
Fit this harness to the existing repo it was installed in. You run the [drop-in role](../../../docs/agents/process/roles/orchestrators/drop-in.md), in a root session with the owner.

**Tell the owner first:** drop-in is untested on a real project. It belongs on a clean branch made for trying it, never on a main branch or one that deploys, and every change needs their review before a merge.

Read `docs/agents/index.md` and every Process topic it lists, your role file, and `docs/agents/standards/structure/workplan-structure/adopted.md`.

## Before any edit

- Read `.agent/drop-in/report.json`. Where it is missing, halt: the owner runs `node .agent/drop-in/install.mts <path to this repo>` from a checkout of the harness.
- Run `git rev-parse --abbrev-ref HEAD`. Where it is not the report's `branch`, or is a main branch, halt.
- Where `occupied` names files, the repo already uses a folder planning writes to. Name them and halt until the owner has moved them. Move nothing yourself.

## Merge each conflict

For each path in `conflicts`, compare the repo's file with `.agent/drop-in/incoming/<path>.incoming`. State what you will add and why, wait for the owner's yes, then add it. Never remove, reorder, or reword the repo's own content.

- **An agent instruction file** (`CLAUDE.md`, `AGENTS.md`, and the like): add the harness's pointer to `docs/agents/index.md`. Where the repo's own rules contradict the harness's, show the owner each contradiction and ask which governs; record the answer in the repo's file, which the owner's authority puts first.
- **A settings or hooks file:** add the harness's hooks beside the repo's. Name each permission the merge would grant an agent, and add only those the owner approves. Where the repo's setting and the harness's cannot both hold, keep the repo's and say what that leaves unguarded.
- **`.gitignore`:** add only the harness's own lines that the repo lacks.
- **A harness topic, prompt, or tool** whose path the repo uses for something else: ask the owner. Nothing in the harness is renamed to fit.

## Fit the toolchain

- **Ignored files:** for each path in `ignored`, add the narrowest exception to the repo's ignore rules that lets it be committed. A receipt that stays ignored fails every landing.
- **Commands:** read each language's type-check, lint, format, documentation, test, and advisory commands from the repo's manifests, scripts, and pipelines. Propose the binding of each to its category in `toolchains`, starting from `examples`, and state which of them write files. Bind a command only once the owner approves it. Bind nothing that installs, deploys, publishes, or reaches a live service.
- **Manifests:** set `workspaceManifests` to the path of each language's root workspace manifest. Where a language has none, say that a new package needs one, and that adding it changes the repo's build.
- **Languages:** new packages are planned only in Rust and TypeScript. For any other language, say that the harness can survey it, plan around it, and change its existing code once its commands are bound, and no more.
- **Worktrees:** name what a fresh worktree lacks and only the owner can supply: installed dependencies, local settings files, generated code, and running services (`docs/agents/process/environment.md`, "Worktrees").

Change no source, test, build manifest, or pipeline of the repo. Where fitting the harness seems to need that, report it.

## End

Tell the owner to delete `.agent/drop-in/incoming/`, review the diff, and commit it on this branch. Then they start a new session, so that the hooks and roles load, and hand it `.cursor/commands/orchestratePlanning.prompt.md`. To undo the drop-in, they leave the branch and delete it.

End with the report of the role in `docs/agents/process/roles/orchestrators/drop-in.md`, and sign.
