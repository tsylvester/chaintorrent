# Tag matching and obligation surfaces

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

- **Structured `Covers:` matching.** Every unit test's contract header and every executable documentation example's leading comment carries a structured `Covers:` line naming the exact requirement tag(s) it proves, including any `@vN` revision, and also the exact branch tag (including `@vN`) where the folder has a branch contract (see [tests](../../testing/tests/contract-headers.md)).
- **Executable documentation examples** (`///` doctests in Rust; `@example` JSDoc doctests in TypeScript) carry the **public surface**.
- **Test-file headers** (`test.rs` / `test_*.rs` in Rust; `*.test.ts`, `*.interface.test.ts`, `*.guard.test.ts` in TypeScript) carry the **private obligations**.
- **Contract tests** carry the **declarations** (form conformance, producer, consumer, boundary refusal, and port contracts; see [integrationTest](../../testing/scopes/integration/contract-tests.md)).
- **Plan tests** carry **only the plans the planning documents name** (run at the composition root).
- **No carried cross-folder integration entries.** A property that spans folders is a form property, proven against the owning product package's conformance check.
