# Shared standards (all test files and executable doc examples)

Part of [Tests](../tests.md).

- Tests define the requirements for the code to be correct and complete, and assert those requirements are met.
- Assert the desired **passing** state. No RED/GREEN labels in names. New tests are appended to the end of the file; tests for retired branches are removed during revision.
- Tests are stateless — no `"was"`, `"used to be"`, or `"will later"`.
- Requirements are finite and bounded; negative conditions are infinite. Assert bounded requirements and bounded negative cases derived from requirements (such as the TypeScript guard checklist, unaccepted form-descriptor variants, and out-of-bounds boundary refusals).
- Each test covers **one** behavior so a failure names the exact defect.
- Use production types, objects, helpers, builders, and port substitutes. Never invent parallel shadow types.
- Never change an assertion to match broken code — fix the code.
- **Whole-error, opaque-source, and single-use recovery assertions.** Assert an error outcome by equality with the whole expected outer error (`assert_eq!` in Rust; deep value equality in TypeScript over disposition, stage context, family-level refusal details, and owned fields), recover each opaque member source by reference (via `Error` downcasting in Rust or typed `cause`/`instanceof` recovery in TypeScript, including nested inner-family opaque sources) to assert equality with the whole expected member error where equality is implemented, and where applicable extract by value and assert any returned single-use inputs (using test-only constant-time equality on secret and single-use wrappers; see [errors-and-returns](../../code/errors-and-returns/equality-and-recovery.md)).
- Fixtures come from builders, invalidators, product form generators, and port substitutes (see [mocks](../mocks.md)), never hand-rolled.
- In TypeScript, test files live in their node folder (`[folder].interface.test.ts`, `[folder].guard.test.ts`, `[folder].test.ts`, splitting by behavior as `[folder].basic.test.ts`, `[folder].error.test.ts`).
- In Rust, unit tests live in the node folder as `test.rs` (`#[cfg(test)]`), splitting by behavior as `test_basic.rs`, `test_error.rs`; executable documentation examples live as `///` doctests on public items and `//!` module examples.
- Only the [orchestrate role](../../../process/roles/orchestrators/orchestrate.md) executes tests (see [environment](../../../process/environment.md)); every other role proves RED/GREEN compile and lint state statically and reasons from test output provided by the orchestrator or user.
- End each test block with a trailing comment stating the test's unique name so every block has a unique start and stop anchor.
- Reason and write every test block by block in a single turn; halt only once every required block in the file is written.
