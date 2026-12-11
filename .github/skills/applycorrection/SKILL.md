---
name: applycorrection
description: applyCorrection
disable-model-invocation: true
---
Apply an owner-released correction to the named folders' module documentation, package roots, and build manifests (or named planning documents). You run the [correction role](../../../docs/agents/roles.md#correction) on a released correction.

Read `docs/agents/index.md` and every Process topic, `docs/agents/workplan-structure.md` ("Edges" and "Executable spec in module documentation"), `docs/agents/boundaries.md`, `docs/agents/families.md`, the released correction you were handed, the relevant `docs/research` and `docs/planning` documents, and **only** the module documentation, package roots, and build manifests of the folders named.

**Do not read or edit implementation or test files.** Planning roles declare amended obligations strictly through module documentation (`REQ-ID@vN` and `BRANCH-ID@vN`), package roots, and build manifests so the walk routes the built folders to `revise` after the planning commit.

Apply the released correction in dependency and citation order:

- Where the correction names planning documents (`docs/research` or `docs/planning`), update `docs/research` before `docs/planning`, and update each document after every document it cites.
- Where the correction names built or planned folders, update package build manifests for any new dependencies, update package roots for any new folder declarations (zero root re-exports), creating each new folder's directory with `mkdir <path>` (`mkdir -p <path>` in a POSIX shell) before writing its module documentation, update module-documentation cross-references, version affected requirement tags (`REQ-ID@vN`), and add, remove, or version affected branch contract tags (`BRANCH-ID@vN`).
- Keep all module documentation tautological, stateless, unnumbered, and under 1000 characters per line (`docs/agents/line-length.md`).

If any part of the correction conflicts with the rules or planning sources and cannot be applied cleanly, halt with a discovery report (`docs/agents/discovery-halt.md`) for the owner queue.

End with the report of the role in `docs/agents/roles.md` — stating every requirement and branch tag added or versioned and whether the folders form a coupled revision set — and sign.