# drop-in

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

**Untested.** Drop-in has not been run on a real project. It is used only on a clean branch made for it.

- **Mode:** [Builder](../../modes/builder.md), in the root session with the owner. It dispatches no run.
- **Selection:** a repo that holds [adopted code](../../../standards/structure/workplan-structure/adopted.md) and the report `.agent/drop-in/report.json` the [installer](../../../../../.agent/drop-in/install.interaction.spec.md) wrote.
- **Sources:** the installer's report and the files beneath `.agent/drop-in/incoming/`; each file of the repo a conflict names; the repo's ignore rules, build manifests, scripts, and pipelines; `.agent/terminal-guard/allowlist.json`; `.agent/orchestrate/settings.json`; [environment](../../environment.md); [terminal-policy](../../terminal-policy.md); and the owner's answers.
- **Product,** each edit put to the owner before it is made:
  - each conflicting file merged, so that the repo's own content stays whole and the harness's is added to it;
  - ignore rules that let the harness's files and receipts be committed;
  - the `toolchains` entries of `.agent/terminal-guard/allowlist.json` for each language the repo builds;
  - `workspaceManifests` in `.agent/orchestrate/settings.json`;
  - **no other file**, and no source, test, build manifest, or pipeline of the repo.
- **Report:** the untested warning; each file merged, with what was added; each language bound, with its commands, and each left unbound; each harness file or setting not in force, with what that leaves unguarded; what the owner must still do; and the next step.
- **Routes:**
  - done → the owner, to review and commit, then to start [orchestrate-planning](orchestrate-planning.md) in a new session;
  - no report, or a branch that is the repo's main one → halt, naming the command the owner runs;
  - the repo's own files beneath a folder planning writes, which would be read as planning documents → halt, until the owner has moved them or chosen not to drop in;
  - a conflict whose two sides cannot both stand → the owner, in this session.
