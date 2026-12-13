# Tautological, stateless, and unnumbered

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

- Module documentation and planning documents state **what must be true** for a folder to meet its requirements — descriptively, tautologically, and idempotently, regardless of implementation progress.
- Never write stateful or historical narration: no `AMENDED`, `CORRECTED`, `REVISED`, `UPDATED`, or `"was X, now Y"` prose. Revise specifications in place; obligation changes on built folders are tracked mechanically through `@vN` tag revisions (below), never prose change logs.
- Never defer authoring decisions (`"check if"`, `"determine whether"`, `"grep for"`): planning roles resolve exact folder module paths, requirement tags, types, and branch outcomes before implementation begins.
- **Nothing is numbered.** Packages, folders, milestones, clusters, requirements, and branches use descriptive relational identifiers — never ordinals (`Phase 2`, `Step 3`).
