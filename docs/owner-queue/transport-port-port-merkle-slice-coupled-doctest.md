# Proposed correction: include `transport-port/port` (`SW-01@v2`) in the `MerkleVerifiedSliceView` boundary-witness coupled revision set

- **Kind:** proposed correction
- **Source:** `corr-apply-merkle-slice-witness` (`correction` applying released `protocol-products-merkle-commitment-slice-boundary-witness.md`):

  > - **Discovery:** Built `packages/transport-port/src/port` (`transport_port::port`, outside the released item's folder list) constructs a `MerkleVerifiedSliceView` struct literal directly inside its public executable `///` documentation example (`packages/transport-port/src/port/interface.rs` line 470, `Covers: SW-01, SW-06`).
  > - **Impact:** When `revise` adds `pub leading_leaf_prefix_bytes: Vec<u8>` and `pub trailing_leaf_suffix_bytes: Vec<u8>` to `MerkleVerifiedSliceView`, `cargo test -p transport-port` (`Doc-tests transport_port`) will fail to compile `packages/transport-port/src/port/interface.rs` unless `packages/transport-port/src/port` is included in the coupled revision set.
  > - **Proposed planning update:** Amend `packages/transport-port/src/port/mod.rs` to version `SW-01` -> `SW-01@v2` (`SW-06` unchanged) and join the coupled revision set (`Coupled:` line across `protocol_products::merkle_commitment`, `hashing_port::call`, `transport_port::declaration`, `transport_port::port`, `transport_port::call`, `seed_host_port::declaration`, and `seed_host_port::call`, using backtick code spans without intra-doc link brackets, updating the `Coupled:` line on the other six coupled `mod.rs` files in `.agent/worktrees/corr-apply-merkle-slice-witness` to include `` `transport_port::port` ``) before `revise` runs on the coupled set.

- **Blocks:** `packages/transport-port/src/port`, `packages/protocol-products/src/merkle_commitment`, `packages/hashing-port/src/call`, `packages/transport-port/src/declaration`, `packages/transport-port/src/call`, `packages/seed-host-port/src/declaration`, `packages/seed-host-port/src/call`
- **Status:** `released`
- **Resolution:** released by owner; awaiting `correction` -> `validate` -> `documentation` commit.
