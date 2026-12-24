---
name: applycorrection
description: applyCorrection
disable-model-invocation: true
---
Apply a released correction to the named folders' module documentation, package roots, and build manifests (or named planning documents). You run the [correction role](../../../docs/agents/process/roles/planning/correction.md) on a released correction, applying its proposed update as it was released. Your selection is your scope (`docs/agents/process/turn/scope.md`).

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Apply the released correction in dependency and citation order:

- Where the correction names planning documents (`docs/planning`), update each document after every document it cites, and name each chain document, entry, and refined row you edited, with each identifier, package, and dependency you changed.
- Where the correction names built or planned folders, update package build manifests for any new dependencies, update package roots for any new folder declarations (zero root re-exports), creating each new folder's directory with `mkdir <path>` (`mkdir -p <path>` in a POSIX shell) before writing its module documentation, update module-documentation cross-references, version affected requirement tags (`REQ-ID@vN`), and add, remove, or version affected branch contract tags (`BRANCH-ID@vN`). Where the folders form a coupled revision set, write a `Coupled:` line in each folder's module documentation naming the module path of each other folder of the set (`docs/agents/standards/structure/workplan-structure/executable-spec.md`).
- Keep all module documentation tautological, stateless, unnumbered, and under 1000 characters per line (`docs/agents/process/turn/line-length.md`).
- Where you edited a planning document, identify every folder whose module documentation does not conform to a source-unit row or milestone entry your change altered.

If any part of the correction conflicts with the rules or planning sources and cannot be applied cleanly, halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`).

End with the report of the role in `docs/agents/process/roles/planning/correction.md`, and sign.