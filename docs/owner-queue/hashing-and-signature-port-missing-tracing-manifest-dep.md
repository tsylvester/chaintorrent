# `hashing-port` and `signature-port` `Cargo.toml` manifests omit `tracing` required by family `call` entrypoints

- **Kind:** build-manifest omission routed by `validate` / proposed correction
- **Source:** `val-impl-hashing-port-call` (`validate` on built `packages/hashing-port/src/call`) and `val-gen-signature-port-call` (`validate` on planned `packages/signature-port/src/call/mod.rs`)
- **Blocks:** `hashing-port/call` (node commit), `signature-port/call` (documentation commit and build)
- **Status:** `released`
- **Resolution:** Released by owner (`approved & released`); queued for `correction` (`packages/hashing-port/Cargo.toml`, `packages/signature-port/Cargo.toml`, `packages/hashing-port/src/call/mod.rs`) and `revise` (`packages/hashing-port/src/call`).

## Discovery

Under `docs/agents/standards/code/instrumentation/facade.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/planning/system-architecture.md` (lines 548–554), and `docs/planning/tech-stack.md` (line 63), every family call entrypoint (`call_hashing` in `packages/hashing-port/src/call` and `call_signature` in `packages/signature-port/src/call`) must execute inside a direct `tracing` span carrying `(run_key, stage_id, member_id)` and emit a secret-free structured outcome event recording elapsed duration and concrete-independent failure metadata.

Both `packages/hashing-port/Cargo.toml` and `packages/signature-port/Cargo.toml` omit `tracing` under `[dependencies]` (`tracing` `0.1.44` is already pinned in workspace `Cargo.lock`).

## Proposed Correction

1. Add `tracing = { version = "0.1", default-features = false, features = ["std"] }` under `[dependencies]` in `packages/hashing-port/Cargo.toml` and `packages/signature-port/Cargo.toml` (matching `packages/filesystem-port/Cargo.toml`, `packages/operator-escalation-port/Cargo.toml`, `packages/storage-port/Cargo.toml`, `packages/transport-port/Cargo.toml`, `packages/discovery-port/Cargo.toml`, `packages/seed-host-port/Cargo.toml`, and `packages/chain-port/Cargo.toml`), then run `cargo audit -f Cargo.lock`.
2. For `signature-port/call` (`packages/signature-port/src/call/mod.rs`, which already specifies the `tracing` span and outcome-event contract with zero in-folder EO&D), re-run `signature-port` package checks and `validate` toward `documentation: signature-port/call`.
3. For `hashing-port/call` (`packages/hashing-port/src/call`), dispatch `fix` on `packages/hashing-port/src/call/mod.rs` and `revise` on `packages/hashing-port/src/call` to document, implement, and unit-test direct `tracing::info_span!("hashing_port.call", ...)` and structured `tracing::info!` / `tracing::warn!` outcome events, then re-run strict zero-exemption `hashing-port` checks/tests and `validate` toward `node: hashing-port/call`.
