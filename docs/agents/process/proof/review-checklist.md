# Review checklist

The checks a folder is reviewed against. [validate](../roles/planning/validate.md) runs them to judge a folder; [implement](../roles/implementation/implement.md) and [revise](../roles/implementation/revise.md) run them over their own work before their lint pass, so a folder reaches `validate` already meeting them.

Applies to every validate, implement, and revise run. This is a Process topic — it governs all other work.

## How a check passes

- A check passes only on a complete enumeration proving it; the enumeration is the method, not the report.
- A finding exists only when it cites both the folder line or file it concerns and the quoted planning source or rules topic text it fails, with exact locations.
- `"No EO&D detected"` is a valid conclusion ([reviewer](../modes/reviewer.md)).

## The checks

**Grounding.** Every requirement tag, cross-reference, and branch in the folder's module documentation traced to its planning/specification source, and every cited source obligation accounted for (confirming application requirements are never assigned to a harness).

**Edges and boundaries.** Package manifest dependencies (keeping microbenchmark harness libraries in `dev-dependencies` and `[[bench]]` entries at `src/<folder>/bench.rs` with `harness = false`), package-root visibility (`pub mod` vs `pub(crate) mod` in Rust; `exports` subpaths vs internal folders in TypeScript; zero root re-exports, zero `provides`/`index` barrels, zero `mod bench;` declarations in `mod.rs`, and `[folder].bench.ts` omitted from `exports`), module-path-only cross-references, acyclicity, and the concrete/adapter dependency boundary ([boundaries](../../standards/structure/boundaries.md)).

**Form and obligations.** Non-empty `Requirements:` list; non-empty branch contract if and only if the folder holds a function; `@vN` tag versioning on amended obligations; tautological, unnumbered, non-historical wording ([workplan-structure](../../standards/structure/workplan-structure.md)); lines within [line-length](../turn/line-length.md).

**Types, products, and errors.** Strict typing ([types](../../standards/code/types.md)), closed bounded form descriptors, product wrappers/encoders/receipt decoders, secret and single-use wrappers, direct returns without per-function wrappers on family/port/acceptance/orchestrator signatures ([composition](../../standards/code/composition.md)), and family/orchestrator error dispositions, opaque member sources, thread safety, and single-use recovery ([errors-and-returns](../../standards/code/errors-and-returns.md)).

**Families, ports, and side effects.** Family vs algebraic-capability separation; `dyn`-compatible port interface; concrete vs adapter process-boundary separation (including OS entropy/clock/fs ports); form computability from plan and declarations alone; durable store custody, fencing-token leases, reconciliation, and finality modes where irreversible ([families](../../standards/families.md)).

**Principles.** Each principle [best-practices](../../standards/best-practices.md) points to holds for the folder, judged by the sections its file names, including further-member and further-family reach, port vocabulary and trait cohesion, `deps` holding only what is called, scoped handles, bounded and concurrent process-boundary calls, versioned encodings, admitted dependencies, exhaustive matches, explicit integer overflow, and rationale; for a built folder, also required instrumentation and, at a composition root, teardown.

**Built-folder verification (built folders only).**

- Complete `Covers:` tag matching (including `@vN`) across unit tests (private obligations) and executable documentation examples (public surface), plus TypeScript interface and 6-case guard tests where applicable; no tests left behind for retired branches.
- Non-incidental, non-tautological assertions with whole-error equality, opaque-source downcasting, and single-use extraction, and bounded resource access in every test ([tests](../../standards/testing/tests.md)).
- Every test inside its time and memory budget, with no wait on real time, no live outside work, nothing left running when it ends, and no cost exception the settings or the test-runner configuration do not hold ([test cost](../../standards/testing/tests/test-cost.md)).
- Multi-sample form builders/malformed-encoding generators, reusable producer/consumer/port contract runners, or named plan tests where required ([mocks](../../standards/testing/mocks.md), [integration](../../standards/testing/scopes/integration.md)); a fuzz target for every function taking untrusted input ([fuzz](../../standards/testing/scopes/fuzz.md)).
- Instrumentation assertions captured only through the workspace's telemetry-capture package, with no subscriber, subscriber installation, or capture harness of the folder's own ([telemetry capture](../../standards/testing/tests/telemetry-capture.md)).
- [Required instrumentation](../../standards/code/instrumentation/required-instrumentation.md) in adapters, and none elsewhere; each file against the topics the [routing matrix](../../index.md#implementation-routing) names for its kind and its package's role; clean check, documentation, lint, and test outputs.

## The builder's self-review

An [implement](../roles/implementation/implement.md) or [revise](../roles/implementation/revise.md) run, once its last file is written and before its lint pass, runs every check above that bears on a file it wrote or on the folder's module documentation, over the folder as it now stands:

- it resolves each finding in a file it may edit, before its lint pass, so its checks and tests prove the resolved state;
- it reports each finding in the folder's module documentation, package root, or build manifest as an edit or addition for [fix](../roles/planning/fix.md), and each finding in a planning document as an addition for [planning-correction](../roles/planning/planning-correction.md), marked [detached](../orchestration/detached.md) where it is;
- the enumeration is its method, not its report.
