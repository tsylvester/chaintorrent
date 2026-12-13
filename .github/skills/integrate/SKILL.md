---
name: integrate
description: integrate
disable-model-invocation: true
---
Write a contract test, port verification test, plan test, or TypeScript outer-boundary integration test to standard (`docs/agents/standards/testing/scopes/integration.md`). Identify which input you were given before reading anything else:

**A folder's or package's module documentation** — the primary path. Identify which tier applies from `docs/agents/standards/testing/scopes/integration.md`:

- **Product-package form conformance tests:** prove every multi-sample seeded form-builder instance passes the receipt decoder conformance check and every malformed-encoding generator instance fails it (replaying persisted shrunken regression cases first).
- **Producer and consumer contract tests (concrete or adapter packages):** invoke the reusable producer-contract and consumer-contract test runners over all accepted input forms/combinations (wiring fixed inner calls to declared inner concretes or inner adapter port substitutes), proving output conformance, refusal of every unaccepted closed descriptor variant, acceptance at each declared bound, refusal just outside each bound, and `ValueRefusal` on malformed encodings.
- **Port-contract verification:** run the family package's reusable port-contract test runner over the stateful port substitute (in the family package) or over the adapter against deterministic local/recorded protocol fixtures (in the adapter package).
- **Composition-root plan tests:** run **only** the plans named in the planning documents end to end through the orchestrator over real in-process concretes and each adapter's port substitute, proving output form conformance, stage refusal + reverse-topological compensations, and lapsed-lease key resumption.
- **TypeScript non-family outer-boundary integration tests:** run real TypeScript functions across the integrated chain and substitute **only** at the outer process boundary — **never** naming a producer-consumer pair of plan stages and **never** mocking both an upstream producer and a downstream call.

If any required real function, runner, or port substitute does not exist yet, halt (`docs/agents/process/turn/discovery-halt.md`).

**A block remedy** — rewrite one existing block in place (`docs/agents/standards/testing/tests/remedies.md`). Never widen mocking to make a failing block pass. If the remedy lacks location, contract/`Covers:` tags, or required change, or if the defect lies in production source rather than the test block, report and halt (`docs/agents/process/turn/discovery-halt.md`).

Every explicit test block carries `Covers`, `Contract`, `Arrange`, `Act`, `Assert` (plus `Boundary` and `Mocked` on boundary/plan blocks), inline markers, and a trailing test-name comment. Close with the complete obligation enumeration (`docs/agents/process/turn/scope.md#coverage-canary`).

Conforms to: `docs/agents/standards/testing/scopes/integration/contract-tests.md`, `docs/agents/standards/testing/scopes/integration/plan-tests.md`, `docs/agents/standards/testing/scopes/integration.md`, `docs/agents/standards/testing/scopes/integration.md`, `docs/agents/standards/testing/tests/remedies.md`.

Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.


