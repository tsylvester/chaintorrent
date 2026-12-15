# Host toolchain missing `cargo-audit` (`cargo audit`) binary for `@advisory` gate

- **Kind:** discovery report
- **Source:** `orchestrate` check pass on `.agent/worktrees/frame-concrete-kem-c12-mp-cat5` (`frame` on package `concrete-kem-c12-mp-cat5`, milestone `Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations`):
  > `cargo audit --file .agent/worktrees/frame-concrete-kem-c12-mp-cat5/Cargo.lock 2>&1 | Tee-Object .agent/worktrees/frame-concrete-kem-c12-mp-cat5/audit.log` failed with exit code `101`:
  > `error: no such command: audit`
  > Under `docs/agents/process/terminal-policy/by-category.md`, package/tool installation (`cargo install cargo-audit`) is denied to agents, and `orchestrate.prompt.md` requires the `advisory` category (`cargo audit`) to pass clean before any commit that changes a build manifest or lockfile. Install `cargo-audit` on the host PATH so manifest- and lockfile-changing units can pass `@advisory` and commit.
- **Blocks:** `packages/concrete-kem-c12-mp-cat5` (`.agent/worktrees/frame-concrete-kem-c12-mp-cat5`), `packages/concrete-signature-ml-dsa-87` (`.agent/worktrees/plan-concrete-signature-ml-dsa-87`, adds `[[bench]]` to `Cargo.toml`), and any `node` commit adding a new `packages/*/fuzz/Cargo.toml` or `Cargo.lock`
- **Status:** `open`
- **Resolution:** Pending owner installing `cargo-audit` on host `PATH`.
