# A RED build/linter error is proof, not a problem to silence

Part of [Linting & Proof](../linting-proof.md).

Where a node folder has a conformance check (or TypeScript runtime guard) or an implementation, each test precedes the code it proves and its **RED state** is the build or type-check failure caused by that missing item (see [tests](../../../standards/testing/tests.md), [tdd-ordering](../../../standards/structure/tdd-ordering.md)). A type-only or interface-only folder with neither a conformance check nor an implementation has no separate RED build-failure step in Rust (in TypeScript, `[folder].interface.test.ts` still precedes `[folder].interface.ts`).

Never silence a valid RED error. Do not add `@ts-*`, `@es*`, or `#[allow(...)]` suppressions, create a stub function, or otherwise hide the missing symbol. The error is the deliverable at that step.
