---
name: validatenode
description: validateNode
disable-model-invocation: true
---
Validate one planned, amended, or built node folder. You run the [validate role](../../../docs/agents/process/roles/planning/validate.md), applying your own in-folder items. Edit nothing outside the selected folder.

Identify from your selection whether you are validating:

- **a planned or amended folder, a built folder whose module documentation a detached fix edited (`docs/agents/process/orchestration/detached.md`), or a documented folder whose module documentation does not conform to a source-unit row or milestone entry a planning-document edit altered, before its documentation commit, or a documented folder whose module documentation cross-references a folder whose module documentation a `test-failure` run edited** (do **not** read implementation source files); or
- **a built folder before its node or coupled revision commit** (also every file in the built folder and the check and test outputs provided by the orchestrator).

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`). A check passes only on a complete enumeration proving it; the enumeration is your method, not your report. A finding exists only when it cites both the folder line/file it concerns and the quoted planning source or rules topic text it fails, with exact locations. `"No EO&D detected"` is a valid conclusion.

Run every check below, and report only its findings:

**Grounding.** Every requirement tag, cross-reference, and branch in the folder's module documentation traced to its planning/specification source, and every cited source obligation accounted for (confirming application requirements are never assigned to a harness).

**Edges and boundaries.** Package manifest dependencies (keeping microbenchmark harness libraries in `dev-dependencies` and `[[bench]]` entries at `src/<folder>/bench.rs` with `harness = false`), package-root visibility (`pub mod` vs `pub(crate) mod` in Rust; `exports` subpaths vs internal folders in TypeScript; zero root re-exports, zero `provides`/`index` barrels, zero `mod bench;` declarations in `mod.rs`, and `[folder].bench.ts` omitted from `exports`), module-path-only cross-references, acyclicity, and the concrete/adapter dependency boundary (`docs/agents/standards/structure/boundaries.md`).

**Form and obligations.** Non-empty `Requirements:` list; non-empty branch contract if and only if the folder holds a function; `@vN` tag versioning on amended obligations; tautological, unnumbered, non-historical wording (`docs/agents/standards/structure/workplan-structure.md`); lines within `docs/agents/process/turn/line-length.md`.

**Types, products, and errors.** Strict typing (`docs/agents/standards/code/types.md`), closed bounded form descriptors, product wrappers/encoders/receipt decoders, secret and single-use wrappers, direct returns without per-function wrappers on family/port/acceptance/orchestrator signatures (`docs/agents/standards/code/composition.md`), and family/orchestrator error dispositions, opaque member sources, thread safety, and single-use recovery (`docs/agents/standards/code/errors-and-returns.md`).

**Families, ports, and side effects.** Family vs algebraic-capability separation; `dyn`-compatible port interface; concrete vs adapter process-boundary separation (including OS entropy/clock/fs ports); form computability from plan and declarations alone; durable store custody, fencing-token leases, reconciliation, and finality modes where irreversible (`docs/agents/standards/families.md`).

**Principles.** Each principle `docs/agents/standards/best-practices.md` points to holds for the folder, judged by the sections its file names, including further-member reach, port vocabulary and trait cohesion, `deps` holding only what is called, scoped handles, bounded and concurrent process-boundary calls, versioned encodings, admitted dependencies, exhaustive matches, explicit integer overflow, and rationale; for a built folder, also required instrumentation and, at a composition root, teardown.

**Built-folder verification (built folders only).** Complete `Covers:` tag matching (including `@vN`) across unit tests (private obligations) and executable documentation examples (public surface), plus TypeScript interface and 6-case guard tests where applicable; no tests left behind for retired branches; non-incidental, non-tautological assertions with whole-error equality, opaque-source downcasting, and single-use extraction (`docs/agents/standards/testing/tests.md`); multi-sample form builders/malformed-encoding generators, reusable producer/consumer/port contract runners, or named plan tests where required (`docs/agents/standards/testing/mocks.md`, `docs/agents/standards/testing/scopes/integration.md`); a fuzz target for every function taking untrusted input (`docs/agents/standards/testing/scopes/fuzz.md`); direct instrumentation facade (`docs/agents/standards/code/instrumentation/facade.md`); each file against the topics `docs/agents/index.md#implementation-routing` names for its kind and its package's role; clean check, documentation, lint, and test outputs.

For each finding against the selected folder whose edit you can state exactly, apply it to the folder as `"replace X with Y"` with `X` quoted verbatim — to its module documentation, and, on a built folder, to its files — keeping module documentation tautological, stateless, unnumbered, and within `docs/agents/process/turn/line-length.md`, and re-check only the lines you edited. Run no check: the orchestrator checks the folder and dispatches a fresh `validate`. Route every other finding by `docs/agents/process/roles/planning/validate.md`, marking each finding and edit detached where `docs/agents/process/orchestration/detached.md` makes it so, and stating each handoff edit as `"replace X with Y"` with `X` quoted verbatim from the routed folder or document. Write nothing outside the selected folder.

End with the report of the role in `docs/agents/process/roles/planning/validate.md`, and sign.
