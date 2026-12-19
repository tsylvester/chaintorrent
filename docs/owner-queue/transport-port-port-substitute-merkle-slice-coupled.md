# Proposed correction: include `transport-port/port_substitute` (`SW-01@v2`, `EC-02@v2`) in the 8-folder `MerkleVerifiedSliceView` boundary-witness coupled revision set

- **Kind:** proposed correction
- **Source:** `rev-merkle-slice-coupled` (`revise` on `protocol-products/merkle_commitment`, `hashing-port/call`, `transport-port/{declaration,port,call}`, `seed-host-port/{declaration,call}` in `.agent/worktrees/rev-merkle-slice-coupled`) and `corr-propose-transport-port-sub-merkle-slice` (`correction` on the discovery report):

  > ### Discovery (`rev-merkle-slice-coupled`)
  >
  > - Running `cargo check --all-targets --all-features --manifest-path .agent/worktrees/rev-merkle-slice-coupled/Cargo.toml -p transport-port` reports zero errors in the three selected `transport-port` folders (`declaration`, `port`, `call`) and fails with 3 `E0063` errors strictly inside the unselected built folder `packages/transport-port/src/port_substitute`, which directly constructs `protocol_products::merkle_commitment::MerkleVerifiedSliceView` without the newly added `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` fields:
  >   - `packages/transport-port/src/port_substitute/port_contract_synthesis.rs:234:23` — `error[E0063]: missing fields leading_leaf_prefix_bytes and trailing_leaf_suffix_bytes in initializer of MerkleVerifiedSliceView`
  >   - `packages/transport-port/src/port_substitute/port_contract_synthesis.rs:349:27` — `error[E0063]: missing fields leading_leaf_prefix_bytes and trailing_leaf_suffix_bytes in initializer of MerkleVerifiedSliceView`
  >   - `packages/transport-port/src/port_substitute/substitute_swarm_ops.rs:321:27` — `error[E0063]: missing fields leading_leaf_prefix_bytes and trailing_leaf_suffix_bytes in initializer of MerkleVerifiedSliceView`
  >
  > ### Proposed Planning Update (`corr-propose-transport-port-sub-merkle-slice`)
  >
  > - **Planning documents (`docs/planning`), research areas (`docs/research`), `Cargo.toml`, and `src/lib.rs`:** None.
  > - **Coupled revision set:** Yes — 8-folder coupled revision set:
  >   1. `protocol_products::merkle_commitment`
  >   2. `hashing_port::call`
  >   3. `transport_port::declaration`
  >   4. `transport_port::port`
  >   5. `transport_port::call`
  >   6. `transport_port::port_substitute`
  >   7. `seed_host_port::declaration`
  >   8. `seed_host_port::call`
  > - **Per-folder module-documentation updates:**
  >   1. `packages/transport-port/src/port_substitute/mod.rs`:
  >      - Version `Requirements:` to `SW-01@v2` and `EC-02@v2`.
  >      - Insert `Coupled: `protocol_products::merkle_commitment`, `hashing_port::call`, `transport_port::declaration`, `transport_port::port`, `transport_port::call`, `seed_host_port::declaration`, `seed_host_port::call`` immediately after `Requirements:`.
  >      - Update the summary paragraph to state that `TransportPortSubstitute` and `run_transport_port_contract` preserve and verify `MerkleVerifiedSliceView` boundary-leaf witness bytes (`leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`) across multi-homed codec re-encoding and synthesized verified-slice fixtures (`SW-01@v2`, `EC-02@v2`).
  >      - Version the 5 affected slice-acquisition / port-contract branches to `@v2`: `BRANCH-INVOKE-ACQUIRE-VERIFIED-PIECES-SUCCESS@v2`, `BRANCH-PORT-CONTRACT-TRANSLATION-OR-MULTI-HOMED-VIOLATION@v2`, `BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v2`, `BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v2`, and `BRANCH-PORT-CONTRACT-VERIFIED@v2`.
  >   2. Update the `Coupled:` line in the 7 existing coupled folders (`packages/protocol-products/src/merkle_commitment/mod.rs`, `packages/hashing-port/src/call/mod.rs`, `packages/transport-port/src/{declaration,port,call}/mod.rs`, `packages/seed-host-port/src/{declaration,call}/mod.rs`) to include `transport_port::port_substitute` alongside the other 6 folders (leaving cross-references, `Requirements:`, branch contracts, and prose unchanged).

- **Blocks:** `packages/protocol-products/src/merkle_commitment`, `packages/hashing-port/src/call`, `packages/transport-port/src/declaration`, `packages/transport-port/src/port`, `packages/transport-port/src/call`, `packages/transport-port/src/port_substitute`, `packages/seed-host-port/src/declaration`, `packages/seed-host-port/src/call`, `packages/seed-host-port/src/reconcile`, `packages/seed-host-port/src/port_substitute`, `packages/concrete-hashing-ct-merkle/src/tree_engine`, `packages/concrete-hashing-ct-merkle/src/concrete`
- **Status:** `released`
- **Resolution:** approved and released by owner; awaiting `correction` -> `validate` -> `documentation:` commit -> 8-folder coupled `revise`.
