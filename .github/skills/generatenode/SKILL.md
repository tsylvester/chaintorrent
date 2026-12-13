---
name: generatenode
description: generateNode
disable-model-invocation: true
---
Author or version the executable module documentation of one declared node folder. You run the [generate role](../../../docs/agents/process/roles/planning/generate.md). Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Do **not** read source implementation files on disk, and do **not** read unrelated folders "for examples" or "for patterns". If a requirement the folder must satisfy is absent from every planning source, or two sources conflict, write nothing and halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`).

Write the selected folder's module documentation (`//!` in `src/<folder>/mod.rs` in Rust; `/** @module */` in `src/<folder>/<folder>.ts` in TypeScript) to conform with `docs/agents/standards/structure/workplan-structure/executable-spec.md`:

1. **Cross-references** — preserve exact module-path links to every folder this folder depends on (never an item inside a folder).
2. **Structured `Requirements:` list (non-empty)** — assign every requirement identifier (`REQ-ID`) cited by the folder's source-unit row (never assigning application requirements to a measurement or compatibility harness).
3. **Structured branch contract** — where the folder holds a function, state per named branch tag (`BRANCH-ID`): the **Condition**, **Decision**, **Dependency called**, and **Outcome** returned (including failure dispositions, opaque member sources, and single-use input recovery where applicable). Where the folder holds only types or an interface, omit the branch contract.
4. **Amending a built folder** — when updating a built folder for changed obligations, increment affected requirement tags (`REQ-ID@vN`) and add, remove, or increment affected branch tags (`BRANCH-ID@vN`) in module documentation alone; never edit test or implementation files (leaving superseded test cleanup to `revise`).

Write tautologically and statelessly (`docs/agents/standards/structure/workplan-structure.md`), with no ordinals, no historical `AMENDED`/`REVISED` prose, and no lines over 1000 characters (`docs/agents/process/turn/line-length.md`). Edit nothing outside the selected folder's module documentation.

End with the report of the role in `docs/agents/process/roles/planning/generate.md`, and sign.