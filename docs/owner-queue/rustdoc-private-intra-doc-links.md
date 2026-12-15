# Workspace `rustdoc` lint for `pub mod` to `pub(crate) mod` intra-doc links

- **Kind:** discovery report
- **Source:** `plan-concrete-hashing-ct-merkle` (`plan` on package `concrete-hashing-ct-merkle`, milestone `Primary OS entropy, sponge/Merkle, KDF, ML-DSA-87, and C12-MP KEM source-unit implementations`):
  > Root `Cargo.toml` `[workspace.lints.rustdoc]` sets `broken_intra_doc_links = "deny"` without `private_intra_doc_links = "allow"`. Packages whose public entry module cross-references an internal `pub(crate) mod` helper folder (`concrete-hashing-ct-merkle/tree_engine`, `adapter-transport-rqbit/piece_verifier`, `adapter-chain-base/*`, `adapter-chain-pq/*`, `concrete-sidecar-stage/wrap_unwrap`) fail `cargo doc --no-deps --document-private-items` under `-D warnings` unless `private_intra_doc_links = "allow"` is added under `[workspace.lints.rustdoc]`.
- **Blocks:** `packages/concrete-hashing-ct-merkle`, `packages/adapter-transport-rqbit`, `packages/adapter-chain-base`, `packages/adapter-chain-pq`, `packages/concrete-sidecar-stage`
- **Status:** `open`
- **Resolution:** Pending owner review.
