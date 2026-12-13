# Composition root lifecycle

Part of [Dependency Injection](../dependency-injection.md).

The composition root wires the application in strict phases so no runtime side effect precedes plan admission (see [families](../../families/construction-and-wiring.md)):

1. **Configuration intake and cycle check.** Plan intake admits the configuration document and maps member names to family identifiers by their declared spellings. The composition root walks the declaration graph from selected stage members through each member's declared inner selections, refusing any cycle as a composition refusal, and runs each member's settings admission (refusing invalid settings as configuration refusals).
2. **Pre-fold declaration collection.** Across the cycle-free declaration graph, the composition root collects each member's static declaration from its package, constructing ahead of the fold **only** adapters whose declared forms must be read from the outside service (opening only the session that read needs, refusing read failures as service-declaration refusals, and performing no other effect).
3. **The fold.** The orchestrator folds the plan DAG over declarations and plan parameters alone, refusing the plan at the first violation.
4. **Post-fold construction and wiring.** Once the fold admits the plan, the composition root constructs each remaining member in the declaration graph, deepest inner selection first, each once, supplying operational settings (which never appear in plans or forms) to constructors here. Each concrete receives **only** the inner family call its own declaration names, holding only that declared inner selection and never relaying another member's selection. Each stage's family call receives its constructed members keyed by identifier.
5. **Driving adapters.** Driving adapters are built at the composition root, hold whatever long-lived session the outside service requires, convert inbound messages into the plan's input object under a fold-admitted intake form, and invoke the orchestrator.

**Teardown.** On shutdown the composition root stops each driving adapter from accepting work, lets in-flight family calls settle until the drain deadline its configuration declares, then disposes each constructed member in reverse construction order, each once, closing the sessions it holds, and flushes the instrumentation collector last. A call still unsettled at the deadline is abandoned without renewing its lease, so its record lapses to reconciliation (see [families](../../families/irreversible-effects.md)).
