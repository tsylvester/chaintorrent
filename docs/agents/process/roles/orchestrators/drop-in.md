# drop-in

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

**Untested.** Integrating Paynless into a pre-existing repo is untested on a real project. Although `npx paynless install` safely places files without overwriting existing ones, the full `orchestratePlanning` → `research` → `orchestrate` flow has not yet been proven to parse an existing codebase, mark pre-existing packages as adopted, and avoid reworking existing assets to match Paynless standards. It belongs on a clean branch made for trying it, never on a main or deploy branch, and every change needs the owner's review before a merge.

- **Mode:** [Builder](../../modes/builder.md), in the root session with the owner. It dispatches no run.
- **Selection:** a repo that holds [adopted code](../../../standards/structure/workplan-structure/adopted.md) and `.agent/paynless.lock.json` written by `npx paynless install` (or `npx paynless install --local`).
- **Sources:** `.agent/paynless.lock.json` (including its `mode` and `conflictedPaths`), staged copies beneath `.agent/incoming/`, conflict notes under `docs/owner-queue/paynless-conflict-*.md`; each file of the repo a conflict names; the repo's ignore rules, build manifests, scripts, and pipelines; `.agent/terminal-guard/allowlist.json`; `.agent/orchestrate/settings.json`; [environment](../../environment.md); [terminal-policy](../../terminal-policy.md); and the owner's answers.
- **Product,** each edit put to the owner before it is made (never remove, reorder, or reword the repo's own content):
  - **each conflicting file merged** (comparing the repo's file with `.agent/incoming/<path>` for every entry in `conflictedPaths`):
    - **agent instruction files** (`CLAUDE.md`, `AGENTS.md`, and the like): add the pointer to `docs/agents/index.md`; show any contradiction with the repo's own rules, ask which governs, and record the answer in the repo's file (the owner's authority comes first);
    - **settings or hooks files:** add the harness's hooks beside the repo's, naming each permission the merge grants and adding only those approved; where settings cannot both hold, keep the repo's and state what stays unguarded;
    - **`.gitignore`:** add only the harness's own lines that the repo lacks;
    - **harness topic, prompt, or tool collisions:** ask the owner; nothing in the harness is renamed to fit;
  - **ignore rules** (when lockfile `mode` is not `--local`): run `git check-ignore` on the installed harness paths and receipt locations and add the narrowest exception so they can be committed (an ignored receipt fails every landing);
  - **the `toolchains` entries of `.agent/terminal-guard/allowlist.json`:** read each language's type-check, lint, format, documentation, test, and advisory commands from the repo's manifests, scripts, and pipelines; propose each binding from `examples`, stating which write files, and bind only after approval; bind nothing that installs, deploys, publishes, or reaches a live service;
  - **`workspaceManifests` in `.agent/orchestrate/settings.json`:** set to each language's root workspace manifest path; where a language has none, note that a new package needs one and changes the repo's build;
  - **languages & worktrees (reported, not edited):** new packages are planned only in Rust and TypeScript (other languages may be surveyed, planned around, and changed once bound); name what a fresh worktree lacks and only the owner can supply per [environment](../../environment.md) ("Worktrees"): installed dependencies, local settings files, generated code, and running services;
  - **no other file**, and no source, test, build manifest, or pipeline of the repo (report if fitting seems to require one).
- **Report:** the untested warning; each file merged, with what was added; each language bound, with its commands, and each left unbound; each harness file or setting not in force, with what that leaves unguarded; what the owner must still supply or do; and the next step.
- **Routes:**
  - done → the owner, to delete `.agent/incoming/` and resolved `docs/owner-queue/paynless-conflict-*.md` notes, review the diff (optionally running `npx paynless verify`), and commit on the branch (or keep local in `--local` mode); then start a new session so hooks and roles load and hand it `orchestratePlanning`. To undo, run `npx paynless uninstall` (or leave and delete the branch);
  - missing `.agent/paynless.lock.json` → halt: the owner runs `npx paynless install` (or `npx paynless install --local` for a borrowed repo);
  - lockfile `mode` is not `--local` and `git rev-parse --abbrev-ref HEAD` is a main or default branch (`main`, `master`) → halt until the owner switches to a clean branch;
  - unrelated repo files in `docs/planning/`, `docs/research/`, or `docs/owner-queue/` (ignoring `.gitkeep` and `paynless-conflict-*.md`), which would be read as planning documents → halt and name them until the owner moves them or chooses not to drop in; move nothing yourself;
  - a conflict whose two sides cannot both stand → the owner, in this session.
