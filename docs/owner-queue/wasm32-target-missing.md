# `wasm32-unknown-unknown` Rust target not installed locally

- **Kind:** toolchain prerequisite
- **Source:** Stage 2a-1a `run-checks` (`ee4061ed-3086-47ae-ac5d-3e33dfc324a5`) in `.agent/worktrees/wt-15`
- **Blocks:** Phase 2a `L0` `wasm32-unknown-unknown` compilation verification gate (`PC-1`: `cargo check --workspace --exclude ct-test-support --target wasm32-unknown-unknown --no-default-features --locked`)
- **Status:** `open`
- **Resolution:** _(open until the owner installs the `wasm32-unknown-unknown` target for pinned Rust `1.98` and verifies all `7` production `L0` crates compile cleanly for `wasm32-unknown-unknown --no-default-features`)_

## Required Owner Action

The `wasm32-unknown-unknown` target is missing from the local Rust toolchain (`error[E0463]: can't find crate for core` / `std`), and `rustup` is outside `.agent/terminal-guard/allowlist.json`. Run:

```sh
rustup target add wasm32-unknown-unknown
cargo check --workspace --exclude ct-test-support --target wasm32-unknown-unknown --no-default-features --locked
```

Until installed, agents verify `L0` production crates (`ct-boundary-wrappers`, `ct-canonical-frame`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify`, `ct-core-types`, `ct-chain-boundary`) using host `--no-default-features --locked` checks plus static `L0` Wasm-purity audits (zero `alloy-*`, `tokio`, `std::fs`/`std::net`/`std::process`/`std::env`/`std::time`, `f32`/`f64`, or `ct-test-support` in production `[dependencies]`) and do **not** claim local `wasm32` compilation passed.
