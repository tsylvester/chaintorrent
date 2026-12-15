# `protocol-products/credential_forms` `@v3` Category 5 `C12-MP` matrix ceiling

- **Kind:** proposed correction
- **Source:** `gen-lc-c12_mp_kem` (`generate` on folder `lattice-capability/c12_mp_kem`):
  > Built `packages/protocol-products/src/credential_forms/mod.rs` sets `MAX_C12_MP_MATRIX_A_BYTES = 655_360` (`640 KiB`), which is strictly below the lossless bit-packed information-theoretic minimum of both zero-error Category 5 `C12-MP` profiles mandated by `E93` and `E94` (`E93` Cat 5 Strict Cauchy–Schwarz `605` `R_p` polys @ `35` bits = `677,600` B min / `~702.3 KiB` with `A_1`; `E94` `CT-MLWE-KEM-5` `576` `R_p` polys @ `37` bits = `681,984` B min / `~710.5 KiB` with `A_1`).
  > Proposed owner-released `correction` (`@v3` on `protocol-products/credential_forms`): raise `MAX_C12_MP_MATRIX_A_BYTES` to `786_432` (`768 KiB`), `MAX_C12_MP_PARAMETER_SET_ABI_BYTES` to `942_400` (`ENCODED` `942_401`), and `MAX_ALTERNATIVE_D_PARAMETER_SET_ABI_BYTES` to `943_616` (`ENCODED` `943_617`), then re-dispatch `generate` on `lattice-capability/c12_mp_kem`.
- **Blocks:** `packages/lattice-capability/src/c12_mp_kem`, `packages/lattice-capability/src/lnp22_ve_prover`, `packages/lattice-capability/src/lnp22_ve_verifier`, `packages/concrete-kem-c12-mp-cat5/src/concrete`
- **Status:** `released`
- **Resolution:** Released by owner for `@v3` correction on `protocol-products/credential_forms`.
