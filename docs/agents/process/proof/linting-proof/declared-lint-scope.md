# Lint scope is declared, not suppressed

Part of [Linting & Proof](../linting-proof.md).

The workspace lint table denies constructs in production code that test-support builders legitimately use, such as `expect` on an invariant-guaranteed construction. 

In Rust, each test module, `mock.rs` (behind `#[cfg(any(test, feature = "test-support"))]`), and `bench.rs` (external `[[bench]]` target) carries at most one module-level `allow` naming only the workspace lint-table entries it is structurally exempt from (such as `clippy::expect_used`, or `clippy::too_many_arguments` on a builder whose arity is set by its handed fields). 

The only production-code exception is an arm-scoped `#[expect(clippy::wildcard_enum_match_arm, reason = "...")]` inside a concrete or adapter on the single admitted fallback arm of a vendor `#[non_exhaustive]` enum (see [closed-set-matches](../../../standards/code/types/closed-set-matches.md)). 

An `allow` anywhere else, any source-level `dead_code` suppression for plan-only siblings, or `#[allow(clippy::as_conversions)]` in any file is prohibited.

Lint-clean and documentation-clean are judged on the package checks over all targets, under default features and under all features, and private-plus-public documentation items.
