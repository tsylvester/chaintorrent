# By category

Part of [Terminal policy](../terminal-policy.md).

**Allowed** (the static proof surface every build and lint role depends on across TypeScript, Rust, and private external-runtime counterparts):

- read-only type-check — e.g. `deno check`, `tsc --noEmit`, `cargo check`, `forge build`
- read-only lint — e.g. `deno lint`, `eslint` (no `--fix`), `biome check` (no `--write`), `cargo clippy`, `cargo fmt --check`, `forge fmt --check`
- documentation verification (private and public items alike, unresolved cross-references denied) — e.g. `cargo doc`, `deno doc`, `typedoc`
- formatting — `cargo fmt --all`, which is non-destructive: it rewrites layout only
- directory creation — `mkdir`, which creates only empty directories

**Denied, and why:**

- file read/search (`cat`, `head`, `grep`, `find`, `ls`) — gate 1: use Read / Grep / Glob
- web fetch (`curl`, `wget`) — gate 1: use the internal fetch tool
- test / app execution — gate 2: state is proven by the compiler, not by running; except the root session's commands
- mutation (`git add`/`commit` outside the root session's commits, `fmt --write`, file writes) — gate 2
- installs (`npm i`, `deno add`) — gate 2: mutation + network + supply chain
