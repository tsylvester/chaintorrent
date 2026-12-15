---
name: applycorrection
description: applyCorrection
disable-model-invocation: true
---
Apply an owner-released correction to the named folders' module documentation, package roots, and build manifests (or named planning documents). You run the [correction role](../../../docs/agents/process/roles/planning/correction.md) on a released correction: an owner-queue item under `docs/owner-queue/` whose status is `released`, holding the proposed update and any edit the owner made to it.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

**Do not read or edit implementation or test files.** Planning roles declare amended obligations strictly through module documentation (`REQ-ID@vN` and `BRANCH-ID@vN`), package roots, and build manifests so the walk routes the built folders to `revise` after the documentation commit.

Apply the released correction in dependency and citation order:

- Where the correction names planning documents (`docs/planning`), update each document after every document it cites, and name each chain document you edited so the orchestrator records it as an upstream change for `orchestrate-planning`. Edit no research-area file (`docs/research`): report a change one needs, for `research-walk`.
- Where the correction names built or planned folders, update package build manifests for any new dependencies, update package roots for any new folder declarations (zero root re-exports), creating each new folder's directory with `mkdir <path>` (`mkdir -p <path>` in a POSIX shell) before writing its module documentation, update module-documentation cross-references, version affected requirement tags (`REQ-ID@vN`), and add, remove, or version affected branch contract tags (`BRANCH-ID@vN`). Where the folders form a coupled revision set, write a `Coupled:` line in each folder's module documentation naming the module path of each other folder of the set (`docs/agents/standards/structure/workplan-structure/executable-spec.md`).
- Keep all module documentation tautological, stateless, unnumbered, and under 1000 characters per line (`docs/agents/process/turn/line-length.md`).
- Where you edited a planning document, identify every folder whose module documentation does not conform to a source-unit row or milestone entry your change altered, so `orchestrate` routes them to `validate`.

If any part of the correction conflicts with the rules or planning sources and cannot be applied cleanly, halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) for the owner queue.

End with the report of the role in `docs/agents/process/roles/planning/correction.md`, and sign.