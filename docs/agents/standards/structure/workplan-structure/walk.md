# The walk and progress

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

- **The walk.** The walk is the [orchestrate role's](../../../process/roles/orchestrators/orchestrate.md) own procedure: it reads the committed folder graph, module documentation, build, documentation, and test check outputs, the runs in flight, and the owner queue ledger — **no script, command, marker, checkbox, or stored state performs it**. Its one store is the [handoff's](../../../process/orchestration/handoff.md) path lines, which carry its result for each path between events and sessions, checked against disk, in worktrees, by the read-only probe (`node .agent/orchestrate/probe.mts`) before a path is acted on. It runs over each path a returned run or a landed commit opens or releases.
- **Rejection rules.** Walking dependencies first, it rejects any package or folder cycle, and any function-holding folder whose committed module documentation declares `Requirements:` tags and zero branch tags.
- **Declared, documented, done, and ready.**
  - A folder is *declared* when its committed module root holds only its cross-references; it awaits `generate`. It is *documented* when its module documentation is committed with its `Requirements:` tags and branch contract. It is *done* when it is committed and meets its requirements (mechanical `Covers:` tag match including `@vN` revisions + passing build, doc, and test checks).
  - A plan-only folder has obligations and no tests, so it is not done; an amended built folder has a new or `@vN` tag with no matching `Covers:` yet, so it is not done.
  - An *amended* folder is a built folder whose committed cross-references differ from the dependencies its source-unit row names, or whose `Requirements:` tags differ from the requirement identifiers its row cites: it awaits `generate`, read from disk with no marker.
  - A *coupled* set is the built folders whose module documentation names each other in a `Coupled:` line ([executable spec](executable-spec.md)); it is revised and committed together.
  - The walk reports every documented folder that is not done whose dependencies are all done, and every amended folder for `generate`.
- **Revise waits for pending tag changes.** A built folder (or coupled set) the walk would report for `revise` is held, and reported as held with what holds it, while any of these stands, so that one `revise` meets every tag change that is already on its way:
  - the folder is amended, or a `generate`, `validate`, or `fix` run of its documentation unit is in flight or its documentation commit has not landed;
  - a returned `refine`, `correction`, or `planning-correction` run whose planning-document commit has not landed altered the folder's source-unit row or the milestone entry whose Scope names its module path;
  - a `released` proposed correction in the owner queue names the folder or a folder of its coupled set.

  Each of these ends at a commit or a dispatch, so the hold ends with it; once none stands, the walk reports the folder for `revise` with every unmet tag at once.
- **Judgment.** Whether tests genuinely prove the requirements and branches is judged in review (`validate`) before commit; the committed folder is the record of progress.
