# Contract, Port, Plan, and Boundary Integration Tests

Part of the [Tests](tests.md) topic; the [shared standards](tests.md#shared-standards-all-test-files) and [fixture rules](tests.md#fixtures-call-the-builder-directly) apply here.

Cited by: planning view (`generate`, `validate`) and implementation view (product packages, family packages, concrete and adapter packages, composition roots, and TypeScript non-family boundary integrations). Governed by all Process topics.

<a id="contract"></a>
<a id="contract-tests"></a>
## Contract tests (Rust and TypeScript)

### The form is the contract

A form is the contract between a producer and its consumers (see [families](families.md#family-boundary-types)). A consumer reads a product only through the form's typed view returned by the owning product package's receipt decoder, so it relies on no property the form does not declare. No cross-folder integration entry is ever carried between folders.

### Owning product-package conformance tests

The package owning a product type defines, for each form of that type, its typed view, its encoder, and its receipt decoder (which is the form's conformance check, taking related inputs too where the form states a relation). Behind the dedicated `test-support` feature (Rust) or `/test-support` export (TypeScript), it exports per-form multi-sample builders (covering every closed descriptor variant, every declared bound, and seeded interior range instances, plus related input tuples for relational forms) and malformed-encoding generators under valid descriptors, with minimal-failing-case shrinking and persisted regression cases replayed first (see [mocks](mocks.md#product-form-builders-and-malformed-encoding-generators)).

The owning package's own tests prove:

- every instance emitted by every form builder passes the receipt decoder conformance check; and
- every case emitted by every malformed-encoding generator fails the conformance check.

### Producer contract tests

Behind test-support, product and family packages export reusable **producer-contract test runners**. Each concrete or adapter package runs them in its own test target against its implementation over form-builder instances of every accepted input form and input combination, proving every emitted output passes the conformance check for the computed output form.

### Consumer contract tests and bounded descriptor refusals

Each concrete or adapter package likewise runs the reusable **consumer-contract test runner** in its own test target over instances from the consumed product packages:

- every accepted form (and accepted multi-input combination, with related tuples where a relation is declared) succeeds;
- every variant of the closed form-descriptor type that the consumer does not accept is refused;
- for each accepted descriptor variant, acceptance holds **at each declared bound** and refusal holds **just outside each declared bound**; and
- malformed encodings or invalid values under an accepted form descriptor fail with a `ValueRefusal` (returning any unconsumed single-use inputs inside the error).

### No producer-consumer stage pairs

**No test names a producer-consumer pair of plan stages.** Every constraint is declared against a consumed form, and both producers and consumers are proven against the same receipt-decoder conformance check, so form matching in the fold covers every edge any plan can contain.

A concrete's inner call is part of its own transform, not a plan edge: the concrete's producer and consumer contract tests wire it with the real inner concretes its declaration names, or with the port substitute where the inner family is an adapter.

<a id="port-substitutes-and-port-verification"></a>
## Port substitutes and port verification (Rust and TypeScript)

Behind test-support, each family package for an outside service or OS process boundary exports a stateful in-memory **port substitute** and a reusable **port-contract test runner** covering every response, refusal, lease-token rule, and single-use custody state its contract specifies (see [mocks](mocks.md#port-substitutes)):

1. **Substitute verification.** The family package runs the port-contract test runner over its port substitute.
2. **Deterministic adapter verification (package checks).** Each adapter package runs the same port-contract test runner over its adapter against deterministic local or recorded protocol fixtures, so package checks require no live external service.
3. **Live adapter verification (outside package checks).** Each adapter package also runs the same port-contract test runner over its adapter against a test instance of the live service, executed by the [orchestrate role](roles.md#orchestrate) outside package checks at the cadence the adapter's configuration states. A live verification failure fails **no folder**: it is a discovery that the port substitute or recorded fixtures drifted from the live service, routed to the owner queue, and fixtures are re-recorded from the live service once the port contract and port substitute agree with it again.

A concrete's test reaches an adapter refusal by constructing the concrete with the port substitute in that refusal state and asserting that its typed member error carries the port's refusal unchanged.

<a id="plan"></a>
<a id="plan-tests"></a>
## Plan tests (composition-root package)

The package holding an application's composition root runs **only the plans the planning documents name**, end to end through the orchestrator, wired with the real in-process concretes and each adapter's port substitute. Each plan test proves:

1. **Happy-path conformance** — the fold admits the plan, the plan runs to its output products, and every output product passes the receipt-decoder conformance check for its computed form.
2. **Refusal and saga compensation** — each stage capable of raising a post-admission refusal (reached via an invalid runtime value or a port-substitute refusal state) returns the orchestrator error carrying its stage context, runs wired compensations in reverse topological order over provisionally committed stages, and allows recovery of unconsumed single-use inputs on pre-effect refusals.
3. **Lapsed-lease resumption** — a run resumed by key after an in-flight lease lapses reconciles and completes without repeating an already-settled irreversible effect.

Every property outside the named plans is proven at the form, producer, consumer, or port level.

<a id="integration"></a>
## TypeScript non-family boundary integration tests

For TypeScript application layers outside plan-stage transforms (such as UI, client state, or non-family module chains crossing a single external adapter seam):

- Exercise the **real** implementations of every module in the chain; substitute **only** at the outer process boundary.
- **Never mock both an upstream producer and a downstream call in the same integration test**, and never mock a function that is part of the integrated chain.
- Carry the full contract header (`Covers`, `Contract`, `Boundary`, `Mocked`, `Arrange`, `Act`, `Assert`) plus inline `// Arrange` / `// Act` / `// Assert` markers, where `Boundary` names the chain of real functions and `Mocked` names the outer-edge port substitute (and therefore what the test does not prove).
- If any real function in the chain is not built yet, halt and report (see [discovery-halt](discovery-halt.md)).


