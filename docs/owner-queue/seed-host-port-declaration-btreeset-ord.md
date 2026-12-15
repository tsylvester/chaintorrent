# `seed-host-port/declaration` `BTreeSet` over non-`Ord` upstream `boundary-wrappers` and `protocol-products` enums

- **Kind:** discovery report
- **Source:** `impl-seed-host-port-decl` (`implement` on folder `seed-host-port/declaration` in `.agent/worktrees/impl-seed-host-port-declaration`):
  > `packages/seed-host-port/src/declaration/mod.rs` declares `std::collections::BTreeSet` fields (`SeedHostAuthorityScope::admitted_commitment_schemes: BTreeSet<CommitmentSchemeId>` and `SeedHostDeclaration` sets `BTreeSet<MerkleCodecKind>`, `BTreeSet<SwarmCodecKind>`, `BTreeSet<SwarmLocatorKind>`, `BTreeSet<SingleUseFormDescriptor>`), whereas those five upstream closed types in built `boundary-wrappers/{secret_wrapper,single_use_wrapper}` and `protocol-products/{merkle_commitment,swarm_locators}` derive only `Clone, Copy, Debug, PartialEq, Eq, Hash` without `PartialOrd, Ord`.
  > Proposed resolution (either option):
  > - Option A (local `fix` on `seed-host-port/declaration` with zero upstream `@vN` churn): represent those bounded deduplicated sets in `seed-host-port/declaration` as canonical `wire_code()`-sorted deduplicated slices/vectors (or `HashSet` / bitmask-backed closed-set collections) instead of `std::collections::BTreeSet<T>`.
  > - Option B (upstream `correction`): derive `PartialOrd, Ord` on `SecretFormDescriptor`, `PublicSingleUseMaterialKind`, `SingleUseFormDescriptor`, `CommitmentSchemeId`, `MerkleCodecKind`, `SwarmCodecKind`, and `SwarmLocatorKind`.
- **Blocks:** `packages/seed-host-port/src/declaration`
- **Status:** `open`
- **Resolution:** Pending owner selection of Option A (local `seed-host-port/declaration` collection representation) or Option B (upstream `Ord` derives).
