# Port substitutes and port verification (Rust and TypeScript)

Part of [Contract, Port, Plan, and Boundary Integration Tests](../integration.md).

Behind test-support, each family package for an outside service or OS process boundary exports a stateful in-memory **port substitute** and a reusable **port-contract test runner** covering every response, refusal, lease-token rule, and single-use custody state its contract specifies (see [mocks](../../mocks/port-substitutes.md)):

1. **Substitute verification.** The family package runs the port-contract test runner over its port substitute.
2. **Deterministic adapter verification (package checks).** Each adapter package runs the same port-contract test runner over its adapter against deterministic local or recorded protocol fixtures, so package checks require no live external service.
3. **Live adapter verification (outside package checks).** Each adapter package also runs the same port-contract test runner over its adapter against a test instance of the live service, executed by a [run-checks](../../../../process/roles/orchestrators/run-checks.md) run the [orchestrate role](../../../../process/roles/orchestrators/orchestrate.md) dispatches outside package checks at the cadence the adapter's configuration states. A live verification failure fails **no folder**: it is a discovery that the port substitute or recorded fixtures drifted from the live service, routed to the owner queue, and fixtures are re-recorded from the live service once the port contract and port substitute agree with it again.

A concrete's test reaches an adapter refusal by constructing the concrete with the port substitute in that refusal state and asserting that its typed member error carries the port's refusal unchanged.
