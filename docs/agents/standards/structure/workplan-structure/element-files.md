# Element files by language

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

Within a node folder, files are written in dependency order: interface, then builders, then tests, then conformance checks and implementation, wired into the folder's module root at each step (see [tdd-ordering](../tdd-ordering.md)).

| Role in node folder | TypeScript | Rust |
| --- | --- | --- |
| folder module root & executable spec | `[folder].ts` carrying `/** @module */` (`Requirements:`, cross-references, branch contract, `@example` doctests) | `mod.rs` carrying `//!` (`Requirements:`, cross-references, branch contract) and `///` doctests |
| interface test | `[folder].interface.test.ts` | — |
| interface | `[folder].interface.ts` | `interface.rs` |
| builders, invalidators & substitutes | `[folder].mock.ts` (exposed via `/test-support` subpath) | `mock.rs`, behind `#[cfg(any(test, feature = "test-support"))]` |
| guard test | `[folder].guard.test.ts` | — |
| conformance check / guard | owning product receipt decoder + `[folder].guard.ts` | owning product receipt decoder (`mod.rs`) |
| unit test | `[folder].test.ts` (may split by behavior as `[folder].*.test.ts`) | `test.rs`, `#[cfg(test)]` (may split by behavior as `test_*.rs`) |
| contract / plan test | `[folder].contract.test.ts` / `[plan].plan.test.ts` (or in-target runner invocation) | `#[cfg(test)]` or `tests/` target invoking reusable contract runner or plan test |
| implementation | `[folder].ts` | `mod.rs` |
| fuzz target (every function taking untrusted input; see [fuzzTest](../../testing/scopes/fuzz.md)) | `[folder].fuzz.ts` (omitted from package `exports`) | `fuzz/fuzz_targets/<folder>.rs` in the package's fuzz crate (`fuzz/Cargo.toml`), exercising only the public and `test-support` surface |
| microbenchmark (optional) | `[folder].bench.ts` (omitted from package `exports`) | `bench.rs` (external `[[bench]]` target at `path = "src/<folder>/bench.rs"` with `harness = false`, never declared via `mod bench;` in `mod.rs`, exercising only the public and `test-support` surface) |

External-runtime counterparts (such as Solidity contracts and Foundry tests under a concrete or adapter package) are private to that concrete or adapter package and verified from its test target (see [families](../../families/ports.md), [mocks](../../testing/mocks/external-runtime-counterparts.md)).
