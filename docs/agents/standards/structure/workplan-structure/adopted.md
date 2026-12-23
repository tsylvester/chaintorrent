# Adopted code

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

## What is adopted

- **Adopted package.** A committed package is *adopted* when it holds code and no folder of it has module documentation with `Requirements:` tags. A file belongs to the package of its nearest enclosing build manifest, and a committed source file beneath no build manifest is adopted by itself.
- **Tooling is not application code.** Files beneath a root folder whose name begins with a dot, such as `.agent/`, `.claude/`, and `.github/`, are neither adopted nor planned.
- **Read from disk.** No marker, list, or stored state names an adopted package. A package this structure plans is never adopted, because its folders hold tags before any of them holds code.
- **A row does not end adoption.** A source-unit row that names a folder of an adopted package is a defect for the owner queue, and that row's path is held. The defect is either a row planned over existing code or a built folder that has lost its tags, and neither is a reason to edit or remove the code.

## What it is owed

- **It satisfies its dependents.** Wherever a selection or the [walk](walk.md) needs a package or folder to be documented or done, an adopted one is.
- **It has no obligations here.** The walk never reports it as declared, documented, amended, or unneeded, and never holds a folder for its missing tags, tests, or form. A cycle that lies wholly inside adopted packages is not refused; a cycle that passes through a node folder is.
- **No other unit's checks run over it.** The format, lint, documentation, strict, and test commands of a unit that plans or builds a node folder name that unit's own package. An error or warning they print from an adopted file is not the unit's.
- **No run edits or removes it.** The exceptions are the lines [frame](../../../process/roles/planning/frame.md) adds to a root workspace manifest to register a package, the lockfile the toolchain rewrites, and an **adopted change**, below.
- **No node folder is added to it.** New work is planned in packages of its own.
- **New code reaches it through an adapter.** An adapter package holds the dependency on it and keeps its types private, as for a [third-party capability](../../families/third-party-capabilities.md). Other production code depends on the adapter's family ([placement](../boundaries/placement.md)).
- **Its behavior is preserved.** What adopted code does is evidence of its behavior and never a requirement; only the owner states whether a behavior is intended ([owner records](../../planning/planning-documents/owner-records.md)). A behavior nobody has explained is kept ([fidelity](../../../process/turn/fidelity.md)).

## An adopted change

An adopted change edits adopted code, and the owner releases each one. A fix inside it, a call from it into a new package, and its removal are all adopted changes.

- **Planned.** The milestone entry states it under Deliverables, by area, and [refine](../../../process/roles/planning/refine.md) gives it a requirement identifier. [correction](../../../process/roles/planning/correction.md) proposes it as an owner-queue item of its own, naming each file it touches.
- **Ready.** It is ready once the owner has released it and every new package it calls is done.
- **Built.** [amend-adopted](../../../process/roles/implementation/amend-adopted.md) builds it in one unit: it [pins](../../testing/tests/pinning.md) the behavior the change must keep, then makes the smallest edit that does it, in the style of the code around it. The standards that govern node folders do not govern adopted files.
- **Checked against its base.** Its package's checks and tests run in the unit's worktree before its first edit and again after its last ([checks](../../../process/orchestration/checks-and-live-verification.md)). A failure the base also has is not the unit's; a new one is.
- **Done.** It is done when it is committed and a test in the adopted code carries `Covers:` with its requirement identifier. A removal is done when the files it names are gone. The [walk](walk.md) reads both from disk.

## Conversion

Adopted code becomes node folders only where the owner asks for it as a story change. The replacement is planned as new packages, an adopted change moves the callers to them, and another removes the old code. Nothing is converted in place, and no role proposes conversion as an improvement.
