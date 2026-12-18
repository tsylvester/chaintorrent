# `loopBound` exhausted on `lattice-capability/lnp22_ve_prover` conformance test OOM (`memory allocation of 7798784 bytes failed`)

- **Kind:** `loopBound` exhausted
- **Source:** `chk-r2-lattice-lnp22-prover` (`run-checks` r2 on `packages/lattice-capability/src/lnp22_ve_prover` in `.agent/worktrees/impl-lattice-lnp22_ve_prover`, following `3/3` `loopBound` test attempts in `implement` and clean `cargo check`, `cargo clippy`, `cargo doc`, and `--doc` passes):

  > ```text
  > running 15 tests
  > test lnp22_ve_prover::test::closed_sets_and_exact_norm_bounds_order_deterministically ... ok
  > test lnp22_ve_prover::test::closed_identifiers_metadata_projections_and_name_admission_cover_known_and_unknown ... ok
  > test lnp22_ve_prover::test::exact_norm_bounds_try_new_validates_wrap_free_ceilings_and_refuses_invalid_thresholds ... ok
  > test lnp22_ve_prover::test::parameter_set_presets_and_try_new_enforce_ring_dimension_abdlop_wrap_free_and_wire_invariants ... ok
  > test lnp22_ve_prover::test_conformance::conformance_runner_detects_zero_sample_count_and_counterfactual_law_violations has been running for over 60 seconds
  > test lnp22_ve_prover::test_conformance::conformance_runner_passes_all_eight_laws_across_cat3_and_cat5_regimes_and_alt_d has been running for over 60 seconds
  > memory allocation of 7798784 bytes failed
  > error: test failed, to rerun pass `-p lattice-capability --lib`
  > ```

- **Blocks:** `packages/lattice-capability/src/lnp22_ve_prover` (`lattice-capability/lnp22_ve_prover`) and `packages/lattice-capability/src/lnp22_ve_verifier` (`lattice-capability/lnp22_ve_verifier`)
- **Status:** `open`
- **Resolution:** awaiting owner review or reset of `loopBound` to diagnose and bound the runaway heap allocation / rejection-sampling loop in `lnp22_ve_prover` conformance tests inside `.agent/worktrees/impl-lattice-lnp22_ve_prover`.
