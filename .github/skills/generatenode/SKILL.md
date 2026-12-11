---
name: generatenode
description: generateNode
disable-model-invocation: true
---
Author or version the executable module documentation of one declared node folder. You run the [generate role](../../../docs/agents/roles.md#generate). Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.

Read `docs/agents/index.md`, every Process topic, `docs/agents/workplan-structure.md`, and every Standards topic governing the folder's role (`docs/agents/families.md`, `docs/agents/types.md`, `docs/agents/composition.md`, `docs/agents/errors-and-returns.md`, `docs/agents/boundaries.md`, `docs/agents/guards.md`, `docs/agents/tests.md`). Then read the selected folder's module root, its dependency-map subgroup row, its milestone section, the technical/research requirements those cite, and **only** the module documentation of the folders its cross-references name.

Do **not** read source implementation files on disk, and do **not** read unrelated folders "for examples" or "for patterns". If a requirement the folder must satisfy is absent from every planning source, or two sources conflict, write nothing and halt with a discovery report (`docs/agents/discovery-halt.md`).

Write the selected folder's module documentation (`//!` in `src/<folder>/mod.rs` in Rust; `/** @module */` in `src/<folder>/<folder>.ts` in TypeScript) to conform with `docs/agents/workplan-structure.md#executable-spec`:

1. **Cross-references** — preserve exact module-path links to every folder this folder depends on (never an item inside a folder).
2. **Structured `Requirements:` list (non-empty)** — assign every requirement identifier (`REQ-ID`) cited by the folder's source-unit row (never assigning application requirements to a measurement or compatibility harness).
3. **Structured branch contract** — where the folder holds a function, state per named branch tag (`BRANCH-ID`): the **Condition**, **Decision**, **Dependency called**, and **Outcome** returned (including failure dispositions, opaque member sources, and single-use input recovery where applicable). Where the folder holds only types or an interface, omit the branch contract.
4. **Amending a built folder** — when updating a built folder for changed obligations, increment affected requirement tags (`REQ-ID@vN`) and add, remove, or increment affected branch tags (`BRANCH-ID@vN`) in module documentation alone; never edit test or implementation files (leaving superseded test cleanup to `revise`).

Write tautologically and statelessly (`docs/agents/workplan-structure.md`), with no ordinals, no historical `AMENDED`/`REVISED` prose, and no lines over 1000 characters (`docs/agents/line-length.md`). Edit nothing outside the selected folder's module documentation.

End with the report of the role in `docs/agents/roles.md`, and sign.