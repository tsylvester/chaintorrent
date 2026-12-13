# Error equality and opaque-source recovery

Part of [Errors and Returns](../errors-and-returns.md).

- **Outer equality.** Every family error and the orchestrator error implement equality over their disposition, stage context, family-level refusal details, and every owned field other than opaque sources.
- **Member error equality.** Every member error derives or implements equality, except a member error carrying unchanged a vendor error that lacks equality: it omits only equality, and that omission propagates only through member errors holding it and stops at the opaque source boundary.
- **Wrapper equality and test assertions.** The secret wrapper and single-use wrapper implement constant-time equality over form descriptor and content only under the test configuration. A test asserts an error by equality with the whole expected outer error, recovers each opaque source by reference (including any nested inner-family opaque source inside a concrete's member error) to assert equality with the whole expected member error where equality is implemented, and where applicable extracts and asserts any returned single-use inputs.
