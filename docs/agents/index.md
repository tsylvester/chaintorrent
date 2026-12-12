# Agent Instruction Index

Single source of truth for how agents work in this repo across **Rust and TypeScript** packages. Every rule lives in exactly one topic file below (DRY / SSOT / SRP). Nothing here is duplicated into a harness's native path — each harness entry file (`CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md`, `.cursor/rules/rules.mdc`, `.windsurf/rules/agent-instructions.md`) is a thin pointer to this index.

## How to use this index

- **Process topics** govern every turn regardless of which file or folder you touch. Read them first, every turn. A dispatched run reads only what [orchestration](orchestration.md#what-a-run-reads) names.
- **Standards topics** govern the content of packages, node folders, module documentation, and source/test files. Planning roles and implementation roles cite the **same** standards topic(s) — the two views never diverge.

## Process topics — govern every turn

- [precedence](precedence.md) — authority order (user → instructions → statement of work), single-turn completeness, rejection-attribution
- [scope](scope.md) — what a scope is; drawing, respecting, and stating it in full; `Covers:` and symbol coverage canaries
- [loop](loop.md) — Read → Analyze → Explain → Propose → (Edit → Lint) → Halt
- [discovery-halt](discovery-halt.md) — cross-folder / wrong-owner / cycle / underspecified → report, propose planning update, halt
- [modes](modes.md) — Builder, Reviewer (EO&D), and Orchestrator
- [traceability](traceability.md) — model signature, required report elements, canary mechanism
- [output](output.md) — no code in chat, no unbidden writes, files written unit by unit, safe edit boundaries
- [fidelity](fidelity.md) — no whole-file rewrites on built files, preserve behavior on refactor, no unrequested renames
- [environment](environment.md) — tools / MCPs, language-server, worktrees, tests/live-verification run only in `orchestrate`, commits only by `orchestrate`
- [terminal-policy](terminal-policy.md) — terminal denied by default; two-gate allowlist including documentation verification; per-env enforcement
- [linting-proof](linting-proof.md) — type-check, lint, and private+public doc-check, once after the edits; plan-only CLI flag allowances vs zero-exemption completed packages; RED proof
- [logging](logging.md) — direct instrumentation facade, secret-wrapper rendering safety, debug by logging, believe failures literally
- [insanity-loop](insanity-loop.md) — break repetitive failure and recover from evidence
- [line-length](line-length.md) — do not hard-wrap at arbitrary width, never write lines over 1000 chars
- [file-length](file-length.md) — a long file is a symptom of repetition, mixed responsibility, or nesting; remedies; length never cut by removing logic
- [orchestration](orchestration.md) — orchestrated runs: the [orchestrate role](roles.md#orchestrate), the walk, parallel dispatch, what a run reads and reports, checks per quiescent touched package, the orchestrator's planning and node commits, the line between planning and building that only the owner crosses, live port verification
- [roles](roles.md) — each role's mode, selection, sources, product, report, and routes over owner records, research areas, planning docs, plan-only folders, and module documentation

## Standards topics — govern packages, node folders, and file content

- [planning-documents](planning-documents.md) — owner records, the chain of planning documents with each template and output, authors, authoring, and the document walk
- [research](research.md) — research area files, identifiers, the backward chain, the walk and its statuses, evidence levels, candidates and exclusions, scratchpads
- [tdd-ordering](tdd-ordering.md) — intra-folder dependency order (`interface → builders → tests → conformance checks & implementation`) and bottom-up package/folder order
- [workplan-structure](workplan-structure.md) — flat child node folders, plan-only packages/folders, edges, executable module documentation (`Requirements:` & branch contracts with `@vN`), commits, and the walk
- [types](types.md) — strict typing, narrowest type, `unknown` only at untrusted boundaries, closed form descriptors, secret and single-use wrappers
- [composition](composition.md) — only objects cross; standalone four-slot signature, family call, `dyn`-compatible port interface, acceptance signature, TypeScript/Rust classes
- [dependency-injection](dependency-injection.md) — composition-root pre-fold/post-fold lifecycle, OS/service process-boundary ports, direct instrumentation facade, context object
- [families](families.md) — bounded product transforms vs algebraic capabilities, product encoders & receipt decoders, ports, acceptance, DAG fold, separate concrete/adapter packages, irreversible side effects & sagas
- [mocks](mocks.md) — owned-object builders, invalidators, function mocks, multi-sample seeded product form builders & malformed-encoding generators, stateful service port substitutes
- [guards](guards.md) — TypeScript runtime type guards (`unknown` narrowing, predicate search, `instanceof` vs params shape) and family product receipt decoders
- [tests](tests.md) — contract headers with `Covers:` tags, opaque-source & single-use error assertions, derangement audit; anchors `#interface` `#guard` `#doctest` `#unit` `#contract` `#plan` `#integration` `#e2e` `#audit`
- [errors-and-returns](errors-and-returns.md) — two-arm outcomes, direct family/port/acceptance/orchestrator returns, failure dispositions + opaque member sources, single-use recovery, data-only outcome records
- [boundaries](boundaries.md) — flat node folders without `provides`/`index` barrels or root re-exports, package dependency boundary, strict acyclicity

## Views

- **Document view** (`orchestrate-planning`, `interview`, `author-document`, `validate-document`, `research-frame`, `research-question`, `research-integrate`, `research-walk`, `research-rederive`, `research-conclude`): turns the owner's concept into the owner records, research areas, and chain of planning documents per [planning-documents](planning-documents.md) and [research](research.md).
- **Planning view** (`refine`, `frame`, `plan`, `generate`, `validate`, `fix`, `correction`, `planning-correction`): structures the work inside the application as plan-only packages, plan-only node folders, module-documentation edges, `Requirements:` tags, and branch contracts per [workplan-structure](workplan-structure.md).
- **Implementation view** (`implement`, `revise`, `lint-complaint`, `test-failure`, and interactive file steps): builds or updates a node folder's files against the same Standards topics and all Process topics.

<a id="implementation-routing"></a>
## Implementation routing

A map from the artifact you are authoring or building to the topics that govern it, the pattern to follow, and its primary halt trigger. Every artifact is also governed by the Process topics; a dispatched run reads the ones [orchestration](orchestration.md#what-a-run-reads) names. [workplan-structure](workplan-structure.md#element-files-by-language) maps node-folder files for TypeScript and Rust.

| Building | Conforms to | Copy from | Halt if |
|---|---|---|---|
| module documentation / executable spec (Rust, TypeScript) | [workplan-structure](workplan-structure.md#executable-spec), [boundaries](boundaries.md), [families](families.md) | `//!` (Rust) and `/** @module */` (TypeScript) spec templates ([workplan-structure#executable-spec](workplan-structure.md#executable-spec)) | a required requirement is absent from planning sources, two sources conflict, or a cross-referenced folder does not exist |
| interface test (TypeScript) | [tests](tests.md#interface), [composition](composition.md), [types](types.md), [errors-and-returns](errors-and-returns.md) | typed-assignment surface and union examples ([interfaceTest](interfaceTest.md)) | a type it needs lives in another folder's interface that does not exist yet |
| interface (Rust, TypeScript) | [composition](composition.md), [types](types.md), [errors-and-returns](errors-and-returns.md), [dependency-injection](dependency-injection.md), [families](families.md) | standalone, port, family-call, and acceptance signatures ([composition](composition.md#family-call-port-and-acceptance-signatures-rust-and-typescript)); family error dispositions ([errors-and-returns](errors-and-returns.md#a-familys-errors)) | a required type has no locatable owner, or a family surface requires a concrete's private type or non-`dyn`-compatible signature |
| mock / builders (TypeScript) | [mocks](mocks.md), [families](families.md) | builder, invalidator, function-mock, and class templates ([mocks](mocks.md#builders--valid-objects-only)); product form builders ([mocks](mocks.md#product-form-builders-and-malformed-encoding-generators)); port substitutes ([mocks](mocks.md#port-substitutes)) | an imported type's builder or an external-service family's port substitute is missing or in the wrong owner |
| mock / builders (Rust) | [mocks](mocks.md), [families](families.md) | `Option`-override builders and handed/produced/independent fields ([mocks](mocks.md#fields-with-no-default-rust)); product form builders ([mocks](mocks.md#product-form-builders-and-malformed-encoding-generators)); port substitutes ([mocks](mocks.md#port-substitutes)); generic dependency rule ([composition](composition.md#type-parameters-follow-dependency-rust)) | an imported type's builder or an external-service family's port substitute is missing or in the wrong owner |
| guard test (TypeScript) | [tests](tests.md#guard), [guards](guards.md), [mocks](mocks.md) | mechanical 6-case checklist ([guardTest](guardTest.md)) | a needed builder or invalidator is absent from its owning folder's mock file |
| conformance check / receipt decoder & guard (Rust, TypeScript) | [families](families.md#family-boundary-types), [guards](guards.md), [types](types.md) | product receipt decoder ([families](families.md#family-boundary-types)); TypeScript guard skeleton and forbidden substitutes ([guards](guards.md)) | an imported type's guard or product decoder is absent from its owning package |
| unit test & executable doc examples (Rust, TypeScript) | [tests](tests.md#unit), [tests](tests.md#doctest), [errors-and-returns](errors-and-returns.md#error-equality-and-opaque-source-recovery), [workplan-structure](workplan-structure.md#the-branch-contract) | `Covers:` five-field contract header ([tests](tests.md#every-test-states-its-contract)); whole-error + opaque-source + single-use assertions ([unitTest](unitTest.md)) | a dependency folder or port substitute does not exist yet, or a branch outcome contradicts the interface |
| contract, port & plan tests (Rust, TypeScript) | [tests](tests.md#contract), [tests](tests.md#plan), [integrationTest](integrationTest.md), [families](families.md) | form conformance, reusable producer/consumer/port contract runners, plan tests, and TypeScript outer-boundary rules ([integrationTest](integrationTest.md)) | a reusable runner, port substitute, or real function in the chain is missing |
| implementation (Rust, TypeScript) | [composition](composition.md), [dependency-injection](dependency-injection.md), [types](types.md), [errors-and-returns](errors-and-returns.md), [guards](guards.md), [logging](logging.md), [families](families.md) | receipt acceptance + receipt decode ([families](families.md#family-boundary-types)); guard-on-entry ([guards](guards.md)); irreversible-effect custody & leases ([families](families.md#irreversible-side-effects-and-saga-orchestration)) | an undeclared dependency or missing decoder/guard is needed, or production code outside a composition root reaches a concrete package |

A file whose package plays one of the architectural roles below is governed both by its row above and by its package role row below (external-runtime counterparts such as Solidity contracts are private to their concrete/adapter package and verified from its test target; see [mocks](mocks.md#external-runtime-counterparts)).

| Package role | Conforms to | Copy from | Halt if |
|---|---|---|---|
| a family or shared-product package | [families](families.md), [boundaries](boundaries.md#package-placement-and-dependency-boundary), [composition](composition.md#family-call-port-and-acceptance-signatures-rust-and-typescript), [errors-and-returns](errors-and-returns.md#a-familys-errors), [mocks](mocks.md#product-form-builders-and-malformed-encoding-generators), [mocks](mocks.md#port-substitutes) | product wrapper/encoder/decoder ([families](families.md#family-boundary-types)); `dyn`-compatible port & family call ([composition](composition.md#family-call-port-and-acceptance-signatures-rust-and-typescript)); acceptance & reconciliation ([families](families.md#the-declaration)) | the port interface requires associated types/generics, or a form property depends on runtime payload values |
| an algebraic-capability package | [families](families.md#what-a-family-is), [composition](composition.md#type-parameters-follow-dependency-rust), [mocks](mocks.md#fields-with-no-default-rust), [boundaries](boundaries.md#package-placement-and-dependency-boundary) | generic capability trait/interface below concretes ([families](families.md#what-a-family-is)) | an algebraic value crosses a family boundary outside a product encoding |
| a concrete or adapter package | [families](families.md), [boundaries](boundaries.md#package-placement-and-dependency-boundary), [errors-and-returns](errors-and-returns.md#a-familys-errors), [integrationTest](integrationTest.md#contract-tests) | private concrete input/output & vendor types; constructor, declaration (or service-declaration reader), settings admission, and member error ([families](families.md#configuration-intake)); producer, consumer, and port contract runners ([integrationTest](integrationTest.md)) | a setting lacks declared bounds/defaults, OS/service state is accessed without an injected port, or vendor/concrete types leak publicly |
| a configuration or plan intake | [families](families.md#configuration-intake), [composition](composition.md#parameter-jurisdiction--what-is-trusted-vs-proven), [guards](guards.md), [types](types.md#a-name-is-a-typed-identifier-text-exists-only-at-a-boundary) | identifier-spelling mapping, declaration-graph cycle check, and settings admissions ([families](families.md#configuration-intake)) | an unmapped member name or cycle is not refused before the fold |
| a composition root / orchestrator | [families](families.md#construction-wiring-and-family-call), [families](families.md#irreversible-side-effects-and-saga-orchestration), [dependency-injection](dependency-injection.md), [integrationTest](integrationTest.md#plan-tests) | pre-fold declaration reads, DAG fold, post-fold bottom-up construction, inner-call wiring, saga finalization/compensation, and named plan tests ([dependency-injection](dependency-injection.md#composition-root-lifecycle)) | construction of non-service-reading members or any side effect precedes fold admission, or finality ordering is violated |



