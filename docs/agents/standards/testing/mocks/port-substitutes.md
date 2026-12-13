# Port substitutes (Rust and TypeScript)

Part of [Mocks](../mocks.md).

Behind the dedicated `test-support` feature (Rust) or `/test-support` export (TypeScript), each family package for an outside service or OS process boundary (entropy, clock, file system, durable idempotency store, at-rest cipher, operator escalation, or remote service) provides:

1. **An in-memory stateful port substitute** implementing the family's dynamically dispatchable port interface (`IMyServicePort`).
   - It is constructed in an explicit initial service state — including a dedicated state for each outer-edge refusal no request payload reaches — and maintains whatever mutable in-memory state the service contract specifies across calls (such as monotonically increasing lease tokens, single-use input custody, and outcome records).
   - **No mock concrete variant is ever added to a family's production member identifier or selection type.** Concretes and plan tests wire the port substitute directly as an injected port dependency or family member in test targets.
2. **A reusable port-contract test runner** covering every response, refusal, and state transition the port contract specifies, executed over the substitute in the family package and over real adapters against deterministic fixtures and out-of-band live services (see [integrationTest](../scopes/integration/port-verification.md)).
