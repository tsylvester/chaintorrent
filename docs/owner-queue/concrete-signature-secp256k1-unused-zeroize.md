# Remove Unused `zeroize` Dependency from `concrete-signature-secp256k1`

- **Kind:** `correction`
- **Status:** `released` (validated by `validate-discovery` run `294f7e2d`; held until Step 2 planning-document pass lands)
- **Created by:** `orchestrate` (split from `concrete-signature-secp256k1-unused-zeroize-and-telemetry-capture-alignment.md` when closing telemetry items under `57c498ab` and `efbf2b01`)
- **Target role:** `correction`
- **Target selection:** `packages/concrete-signature-secp256k1/Cargo.toml`, `packages/concrete-signature-secp256k1/src/concrete`
- **Held paths:** `packages/concrete-signature-secp256k1/Cargo.toml`, `packages/concrete-signature-secp256k1/src/concrete` (held until Step 2 planning-document pass lands)
- **Raised from:** `packages/concrete-signature-secp256k1` (`-D unused-crate-dependencies` audit)

## Discovery Finding (Verified on Disk)

1. **Unused `zeroize` crate dependency (`packages/concrete-signature-secp256k1/Cargo.toml` line 29):** `[dependencies]` declares `zeroize = { workspace = true, features = ["derive"] }`, while zero `.rs` files in `packages/concrete-signature-secp256k1/src/` or `fuzz/` import or reference `zeroize`, failing `-D unused-crate-dependencies`. (Line 28 is `tracing.workspace = true`.)
2. **Stale prose reference (`packages/concrete-signature-secp256k1/src/concrete/mod.rs` line 71):** `BRANCH-SIGN-INVALID-SCALAR-OR-KEY-COMMITMENT-MISMATCH` cites `` (`SecretWrapper` / `zeroize`) `` even though `zeroize` is not imported directly.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/concrete-signature-secp256k1/Cargo.toml`:** Remove unused `zeroize = { workspace = true, features = ["derive"] }` from `[dependencies]` (line 29). Leave `fuzz/Cargo.toml` and `src/lib.rs` unchanged. (Telemetry dependency removal is handled separately by Step 2/Step 3.)

## Module-Documentation Updates for Built Folder `packages/concrete-signature-secp256k1/src/concrete`

- On line 71 (`BRANCH-SIGN-INVALID-SCALAR-OR-KEY-COMMITMENT-MISMATCH`), replace `` (`SecretWrapper` / `zeroize`) `` with `` (`SecretWrapper` and `k256::ecdsa::SigningKey` drop zeroization) ``. Prose-accuracy edit only; zero tag bump required for the `zeroize` finding alone.

## Reach and Coupled Revision Set

- **Affected files:** `packages/concrete-signature-secp256k1/Cargo.toml`, `packages/concrete-signature-secp256k1/src/concrete/mod.rs`.
- **Unaffected sibling and downstream folders:** `packages/concrete-signature-secp256k1/src/{settings,declaration,error}`, `packages/concrete-signature-secp256k1/fuzz/Cargo.toml`; zero workspace packages depend on `concrete-signature-secp256k1`.
- **Coupled revision set:** None.
