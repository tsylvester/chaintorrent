# Test scopes

Each scope is its own topic file. Load only the ones you are working; the shared standards and fixture rules above apply to all of them.

## Members

- **[Interface test (TypeScript)](scopes/interface.md)** — proves a TypeScript interface's contract by typed assignment before the interface exports exist (TDD RED).
- **[Guard test (TypeScript)](scopes/guard.md)** — proves a TypeScript guard has no false positives and no false negatives, per the mechanical case checklist.
- **[Unit test and executable doc examples](scopes/unit.md)** — proves folder requirements and branch contracts (`Covers:` tags), with executable documentation examples carrying the public surface and unit test files carrying private obligations.
- **[Contract, port, plan, and boundary integration tests](scopes/integration.md)** — owns product form conformance tests, reusable producer/consumer/port contract test runners, out-of-band live port verification, composition-root plan tests, and TypeScript non-stage-pair outer-boundary integration tests.
- **[End-to-end test](scopes/e2e.md)** — one story test per story, full-stack through the real interface against real services or local instances of them, outside package checks.
- **[Fuzz test](scopes/fuzz.md)** — every function taking untrusted input has a coverage-guided fuzz target seeded from its malformed-encoding generators, with failing inputs persisted as regression fixtures.
