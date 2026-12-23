# Tests

Tests and executable documentation examples prove a folder's requirements, branch contracts, product form contracts, port contracts, and named application plans. This topic owns shared test standards, contract headers with structured `Covers:` tags, error assertions, fixture rules, test derangement probes, and block remedies across Rust and TypeScript. Scope-specific rules live in [interface](scopes/interface.md), [guard](scopes/guard.md), [unit](scopes/unit.md), [integration and contract](scopes/integration.md), and [e2e](scopes/e2e.md).

Cited by: planning view (`generate`, `validate`) and implementation view (`implement`, `revise`, `test-failure`, `optimize`, and every test prompt). Governed by all Process topics.

## Members

- [Shared standards (all test files and executable doc examples)](tests/shared-standards.md)
- [Every test states its contract and `Covers:` tags](tests/contract-headers.md)
- [Fixtures: call the builder directly](tests/fixtures.md)
- [Repeated cases: one body, many cases](tests/repeated-cases.md)
- [Test derangements](tests/derangements.md)
- [Applying a remedy](tests/remedies.md)
- [Test cost: budgets, waits, and leaks](tests/test-cost.md)
- [Pinning tests: holding what adopted code does](tests/pinning.md)
- [Telemetry capture: one shared capture for the workspace](tests/telemetry-capture.md)

## Precedence

This topic outranks the statement of work. Any folder contract or edit that silences a RED compiler error, omits `Covers:` tags or contract headers, hand-rolls fixtures, elides outer error fields or skips opaque-source downcasting and single-use input extraction, arranges an incidental or tautological test, tests a producer-consumer stage pair, mocks both a producer and a downstream call, captures telemetry outside the shared capture, or retains tests for retired branches is defective — comply with this topic and report the discrepancy.
