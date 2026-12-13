# The walk and progress

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

- **The walk.** The walk is the [orchestrate role's](../../../process/roles/orchestrators/orchestrate.md) own procedure: it reads the committed folder graph, module documentation, and build, documentation, and test check outputs — **no script, command, marker, checkbox, or stored state performs it**. It runs as each run returns and as each commit lands.
- **Rejection rules.** Walking dependencies first, it rejects any package or folder cycle, and any function-holding folder whose committed module documentation declares `Requirements:` tags and zero branch tags.
- **Declared, documented, done, and ready.** A folder is *declared* when its committed module root holds only its cross-references; it awaits `generate`. It is *documented* when its module documentation is committed with its `Requirements:` tags and branch contract. It is *done* when it is committed and meets its requirements (mechanical `Covers:` tag match including `@vN` revisions + passing build, doc, and test checks). A plan-only folder has obligations and no tests, so it is not done; an amended built folder has a new or `@vN` tag with no matching `Covers:` yet, so it is not done. The walk reports every documented folder that is not done whose dependencies are all done.
- **Judgment.** Whether tests genuinely prove the requirements and branches is judged in review (`validate`) before commit; the committed folder is the record of progress.
