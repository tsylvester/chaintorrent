# Linting & Proof

Once the edits are written, the touched files are linted clean, and completion is proven — never assumed.

Applies whenever a file is edited. This is a Process topic — it governs all other work.

Linting does not apply to documents, such as markdown or text.

## Lint and documentation-check once, after the edits

- After the last edit, run the package's type-check, lint, and documentation tool once over private and public items alike with unresolved references denied, and resolve every warning and error in your scope; after resolving, run them again.
- Never run them before the first edit or between edits. The work starts from a clean committed state — in an orchestrated run, its worktree's — and proves only its own increment. The one check between edits is a RED proof (see below).
- Use your own linter tool where available; otherwise run the read-only type-check, lint, and documentation commands from the [terminal-policy](terminal-policy.md) allowlist (`cargo check`, `cargo clippy`, `cargo doc --no-deps --document-private-items`, `cargo fmt --check` in Rust; `deno check` / `tsc --noEmit`, `deno lint` / `eslint` / `biome check`, `deno doc --lint` / `typedoc` in TypeScript).
- Do not claim an in-scope lint or documentation error is pre-existing and ignore it.
- Evaluate whether each error lies inside your assigned folder or in another folder. Resolve in-folder errors; report errors in another folder and halt or route per [discovery-halt](discovery-halt.md) and [roles](roles.md).

## Plan-only CLI flag allowances vs zero-exemption completed packages

The unit of build is the package (see [workplan-structure](workplan-structure.md#commits)):

- **While a package still contains any plan-only folder**, check invocations pass **CLI flag-level allowances** — **never** source-level suppression attributes (`#[allow(...)]`, `@ts-*`, `eslint-disable`) — admitting unused package-internal items exported for planned sibling folders and unused build-manifest dependencies declared for planned folders.
- **Once a package contains zero plan-only folders**, dead-code and unused-dependency checks run with **strict denial and zero exemptions** across all targets and features.

## A RED build/linter error is proof, not a problem to silence

Where a node folder has a conformance check (or TypeScript runtime guard) or an implementation, each test precedes the code it proves and its **RED state** is the build or type-check failure caused by that missing item (see [tests](tests.md), [tdd-ordering](tdd-ordering.md)). A type-only or interface-only folder with neither a conformance check nor an implementation has no separate RED build-failure step in Rust (in TypeScript, `[folder].interface.test.ts` still precedes `[folder].interface.ts`).

Never silence a valid RED error. Do not add `@ts-*`, `@es*`, or `#[allow(...)]` suppressions, create a stub function, or otherwise hide the missing symbol. The error is the deliverable at that step.

## Lint scope is declared, not suppressed

The workspace lint table denies constructs in production code that test-support builders legitimately use, such as `expect` on an invariant-guaranteed construction. In Rust, each test module, `mock.rs` (behind `#[cfg(any(test, feature = "test-support"))]`), and `bench.rs` (external `[[bench]]` target) carries at most one module-level `allow` naming only the workspace lint-table entries it is structurally exempt from (such as `clippy::expect_used`, or `clippy::too_many_arguments` on a builder whose arity is set by its handed fields). An `allow` anywhere else, any source-level `dead_code` suppression for plan-only siblings, or `#[allow(clippy::as_conversions)]` in any file is prohibited.

Lint-clean and documentation-clean are judged on the package checks over all targets, under default features and under all features, and private-plus-public documentation items.

<a id="work-receipts"></a>
## Work receipts

Every run of a command that takes a receipt carries the [receipt suffix](terminal-policy.md#receipt-suffix), so its whole output persists in its receipt file at the root of the checkout it runs in: the repository root, or, in an orchestrated run, its worktree. Each run overwrites the receipt. A dispatched run's final checks leave its receipts in its worktree; the orchestrator's checks for the unit overwrite them there, and those receipts are committed with the unit they prove (see [workplan-structure](workplan-structure.md#commits)).

<a id="recurring-lints-resolve-by-their-owning-rule"></a>
## Recurring lints resolve by their owning rule

A lint below fires on a shape a topic already forbids. On the lint, find its row, apply the mechanical resolution the owning section states, step by step, and lint again. The same section governs authoring, so a file written to it never raises the lint.

| Lint | Shape that raises it | Mechanical resolution |
|---|---|---|
| `clippy::too_many_arguments` outside `mock.rs` | A trait method taking collaborators, borrows, or values as positional arguments, or a standalone function departing from its slot signature | [composition](composition.md#methods-take-params-and-payload-never-positional-arguments-rust) |
| `clippy::enum_variant_names` | An error enum whose variants are named by the callee's verb or by a word every variant shares | [errors-and-returns](errors-and-returns.md#naming-a-variant-that-carries-a-callees-error) |
| `clippy::type_complexity` | A tuple, a `Result` over composed generics, or a nested generic written inline in a signature | [types](types.md#signatures-name-every-type-rust) |

On any of these lints, apply the owning section's resolution; never add an `allow` and never declare a local `type` alias outside `interface.rs`.

## Completion proof

Completion of a node folder requires a lint-clean and documentation-clean package **plus** GREEN test evidence and complete `Covers:` tag matching against every current requirement and branch tag in the folder's module documentation. Record the evidence in an interactive response (e.g. `"Lint & Docs: clean; Tests: not run per policy"`); an orchestrated run reports none, because the orchestrator runs the checks itself (see [orchestration](orchestration.md#reports-are-the-output)). Only the [orchestrate role](roles/orchestrate.md) runs tests; every other role's test evidence comes from the output the orchestrator or user provides (see [environment](environment.md)). Never assume success without proof.


