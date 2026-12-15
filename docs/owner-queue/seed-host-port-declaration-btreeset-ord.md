# `seed-host-port/declaration` `BTreeSet` over non-`Ord` upstream `boundary-wrappers` and `protocol-products` enums

- **Kind:** proposed correction
- **Source:** `impl-seed-host-port-decl` (`implement` on folder `seed-host-port/declaration` in `.agent/worktrees/impl-seed-host-port-declaration`):
  > `packages/seed-host-port/src/declaration/mod.rs` declares `std::collections::BTreeSet` fields (`SeedHostAuthorityScope::admitted_commitment_schemes: BTreeSet<CommitmentSchemeId>` and `SeedHostDeclaration` sets `BTreeSet<MerkleCodecKind>`, `BTreeSet<SwarmCodecKind>`, `BTreeSet<SwarmLocatorKind>`, `BTreeSet<SingleUseFormDescriptor>`), whereas those five upstream closed types in built `boundary-wrappers/{secret_wrapper,single_use_wrapper}` and `protocol-products/{merkle_commitment,swarm_locators}` derive only `Clone, Copy, Debug, PartialEq, Eq, Hash` without `PartialOrd, Ord`.
  > Proposed planning update (`correction` on committed `packages/seed-host-port/src/declaration/mod.rs`, which has zero built dependents yet): replace `std::collections::BTreeSet<T>` on `SeedHostAuthorityScope` and `SeedHostDeclaration` (and their `*ConstructorParams`) in `packages/seed-host-port/src/declaration/mod.rs` with canonical `wire_code()`-sorted deduplicated `Vec<T>` / slice accessors (`&[T]`) so deterministic total ordering and deduplication hold in safe Rust without requiring `@vN` trait-derive churn across four already-completed `boundary-wrappers` and `protocol-products` folders.
- **Blocks:** `packages/seed-host-port/src/declaration`
- **Status:** `open`
- **Resolution:** Pending owner release (`Status: released`).
