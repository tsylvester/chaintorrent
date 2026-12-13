# Plan tests (composition-root package)

Part of [Contract, Port, Plan, and Boundary Integration Tests](../integration.md).

The package holding an application's composition root runs **only the plans the planning documents name**, end to end through the orchestrator, wired with the real in-process concretes and each adapter's port substitute. Each plan test proves:

1. **Happy-path conformance** — the fold admits the plan, the plan runs to its output products, and every output product passes the receipt-decoder conformance check for its computed form.
2. **Refusal and saga compensation** — each stage capable of raising a post-admission refusal (reached via an invalid runtime value or a port-substitute refusal state) returns the orchestrator error carrying its stage context, runs wired compensations in reverse topological order over provisionally committed stages, and allows recovery of unconsumed single-use inputs on pre-effect refusals.
3. **Lapsed-lease resumption** — a run resumed by key after an in-flight lease lapses reconciles and completes without repeating an already-settled irreversible effect.

Every property outside the named plans is proven at the form, producer, consumer, or port level.
