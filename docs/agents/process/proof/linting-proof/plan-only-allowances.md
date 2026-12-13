# Plan-only CLI flag allowances vs zero-exemption completed packages

Part of [Linting & Proof](../linting-proof.md).

The unit of build is the package (see [workplan-structure](../../../standards/structure/workplan-structure/commits.md)):

- **While a package still contains any plan-only folder**, check invocations pass **CLI flag-level allowances** — **never** source-level suppression attributes (`#[allow(...)]`, `@ts-*`, `eslint-disable`) — admitting unused package-internal items exported for planned sibling folders and unused build-manifest dependencies declared for planned folders.
- **Once a package contains zero plan-only folders**, dead-code and unused-dependency checks run with **strict denial and zero exemptions** across all targets and features.
