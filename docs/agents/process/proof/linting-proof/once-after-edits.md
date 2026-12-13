# Lint and documentation-check once, after the edits

Part of [Linting & Proof](../linting-proof.md).

- After the last edit, run the package's type-check, lint, and documentation tool once over private and public items alike with unresolved references denied, and resolve every warning and error in your scope; after resolving, run them again.
- Never run them before the first edit or between edits. The work starts from a clean committed state — in an orchestrated run, its worktree's — and proves only its own increment. The one check between edits is a RED proof (see below).
- Use your own linter tool where available; otherwise run the read-only type-check, lint, and documentation commands from the [terminal-policy](../../terminal-policy.md) allowlist (`cargo check`, `cargo clippy`, `cargo doc --no-deps --document-private-items`, `cargo fmt --check` in Rust; `deno check` / `tsc --noEmit`, `deno lint` / `eslint` / `biome check`, `deno doc --lint` / `typedoc` in TypeScript).
- Every package check includes a dependency-advisory check over the committed lockfile (`cargo audit` in Rust; `npm audit` / `pnpm audit` in TypeScript), and an advisory against an admitted version fails the check. The advisory check reads the network, so the [orchestrate role](../../roles/orchestrators/orchestrate.md) runs it in its check pass ([orchestration](../../orchestration/checks-and-live-verification.md)).
- Do not claim an in-scope lint or documentation error is pre-existing and ignore it.
- Evaluate whether each error lies inside your assigned folder or in another folder. Resolve in-folder errors; report errors in another folder and halt or route per [discovery-halt](../../turn/discovery-halt.md) and [roles](../../roles.md).
