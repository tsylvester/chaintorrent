# Dependency Injection

Collaborators are constructed at the composition root and passed downward as dependencies; never constructed inline inside consumers and never returned upward to callers. This topic owns composition-root construction order, process-boundary dependencies, direct instrumentation, the context object, and why injected `deps` are trusted across Rust and TypeScript.

Cited by: planning view (composition roots, concrete/adapter wiring) and implementation view (interface and implementation steps). Governed by all Process topics.

## Inject at the boundary

- Construct concrete and adapter collaborators at the composition root and pass them down into family calls and stages. Only composition roots — and a concrete package's test target when wiring its declared inner concretes — depend on concrete or adapter packages (see [boundaries](boundaries.md#package-placement-and-dependency-boundary)).
- Preserve bottom-up compilation: product, family, and algebraic-capability packages before concrete and adapter packages, and concretes/adapters before composition roots (see [tdd-ordering](tdd-ordering.md)).
- Type guards (TypeScript) and product receipt decoders (Rust and TypeScript) are **not** injected dependencies; they are called directly from their owning modules.

## Process-boundary sources and direct instrumentation

- **OS and outside sources are injected adapters.** Any source an in-process concrete draws from outside the process — the operating system's entropy, clock, or file system, as well as durable idempotency stores, at-rest secret ciphers, and operator-escalation channels — lies across a process boundary. It is an adapter dependency injected into the concrete, and its family package provides a stateful port substitute so tests reach its failure states without touching the live OS or service (see [families](families.md#concretes-adapters-and-ports)).
- **Instrumentation is the one direct facade exception.** Every module in Rust and TypeScript uses the workspace's instrumentation facade directly, and the application composition root selects and configures the collector (see [logging](logging.md)). Do not wrap or inject logger or metrics adapters.

## Composition root lifecycle

The composition root wires the application in strict phases so no runtime side effect precedes plan admission (see [families](families.md#construction-wiring-and-family-call)):

1. **Configuration intake and cycle check.** Plan intake admits the configuration document and maps member names to family identifiers by their declared spellings. The composition root walks the declaration graph from selected stage members through each member's declared inner selections, refusing any cycle as a composition refusal, and runs each member's settings admission (refusing invalid settings as configuration refusals).
2. **Pre-fold declaration collection.** Across the cycle-free declaration graph, the composition root collects each member's static declaration from its package, constructing ahead of the fold **only** adapters whose declared forms must be read from the outside service (opening only the session that read needs, refusing read failures as service-declaration refusals, and performing no other effect).
3. **The fold.** The orchestrator folds the plan DAG over declarations and plan parameters alone, refusing the plan at the first violation.
4. **Post-fold construction and wiring.** Once the fold admits the plan, the composition root constructs each remaining member in the declaration graph, deepest inner selection first, each once, supplying operational settings (which never appear in plans or forms) to constructors here. Each concrete receives **only** the inner family call its own declaration names, holding only that declared inner selection and never relaying another member's selection. Each stage's family call receives its constructed members keyed by identifier.
5. **Driving adapters.** Driving adapters are built at the composition root, hold whatever long-lived session the outside service requires, convert inbound messages into the plan's input object under a fold-admitted intake form, and invoke the orchestrator.

## Deps are trusted — jurisdiction

`deps` are constructed in trusted TypeScript or Rust by the composition root and are never serialized. The compiler has full jurisdiction over how they are wired:

- `deps` is typed **strong** (by dynamically dispatchable port interfaces or algebraic trait bounds), never `unknown`, and never guarded at function entry.
- Typing `deps` as `unknown` would blind the compiler where it is competent and defeat DI. See [composition](composition.md#parameter-jurisdiction--what-is-trusted-vs-proven) and [guards](guards.md).

## Context object (RequestContext / ExecutionContext)

Where non-family application layers pass shared cross-cutting port handles down a call chain, a single strictly typed, immutable context object may be constructed at the boundary:

- Fully typed, **no optional fields** (`Option` in Rust or `?` / `| undefined` in TypeScript), constructed by a typed context factory that sets **every** field explicitly with no hidden defaults.
- Immutable inside the execution flow, carrying only genuine port dependencies (such as clock, durable store, or cipher ports — never injected logger or metrics adapters).
- Leaf functions accept either the context object or explicit `deps` derived from it — choose one consistent pattern per module.

## Refactor triggers → halt

Stop, report the discovery, propose the planning update, and halt (see [discovery-halt](discovery-halt.md)) when:

- a file exceeds 600 lines — propose decomposing into focused node folders with clear separation of concerns;
- you are tempted to create a deeply nested function — propose extracting helper folders;
- you are working on a function that reads process-boundary state directly instead of through an injected port, is too long, or is too complex.

## Precedence

This topic outranks the statement of work. Any plan or edit that reads OS entropy, clock, file system, or remote services without an injected port, injects a logger/metrics adapter or a type guard, constructs non-declaration-reading members or performs side effects before the fold admits the plan, relays another member's inner selection through an unrelated concrete, gives a context factory optional fields or hidden defaults, or guards/`unknown`-types injected `deps` is defective — comply with this topic and report the discrepancy.


