# Category 5 `issue` debug-profile test cost and 120s producer-contract timeout on `concrete-kem-c12-mp-cat5/concrete`

- **Kind:** decision
- **Source:** `opt-kem-cat5-concrete` (`d4f66316`, `optimize` on `packages/concrete-kem-c12-mp-cat5/src/concrete` in `.agent/worktrees/impl-kem-c12-mp-cat5-concrete`, followed by `fix-kem-cat5-concrete-mod` `69c98983` and clean `chk-fix-kem-cat5-concrete-mod` `299c8d32` `8/8` checks):

  > ## Optimize Report — `packages/concrete-kem-c12-mp-cat5/src/concrete`
  >
  > **Status:** In-folder remedies applied and verified in `.agent/worktrees/impl-kem-c12-mp-cat5-concrete`; **discovery halt** for the remaining over-budget tests and 120s timeout caused by cross-package hotspots in `packages/lattice-capability` (and unoptimized `opt-level = 0` compilation under the `test`/`measure` profile).
  >
  > ### 1. In-Folder Remedies Applied (No Tests, Assertions, Branches, or `Covers:` Weakened)
  >
  > Edited files (all inside `packages/concrete-kem-c12-mp-cat5/src/concrete/`):
  > - `interface.rs`, `constructor.rs`, `hashing_helpers.rs`: Added a bounded (`MAX_VERIFIED_PP_CACHE_ENTRIES = 4`), zero-secret, thread-safe (`Arc<Mutex<Vec<CachedPublicParametersEntry>>>`, never held across `.await`) cache of verified `Arc<C12MpPublicParameters>` on `C12MpCat5Kem`. `verify_public_parameters_and_digest` still invokes `compute_parameter_set_digest` (`call_hashing`) and constant-time `digests_ct_eq` on every call, then serves verified `Arc<C12MpPublicParameters>` on digest + exact packed-bytes match, eliminating repeated `unpack_public_parameters` (`expand_a_bar_prime` + bit-unpacking 500–627 polynomials + `verify_hint_kernel_relation` with 500–726 4-limb CRT-NTTs) across `issue`, `reissue`, `encapsulate`, and `decapsulate`.
  > - `setup_ops.rs`: Reused `setup_out.public_parameters.packed_components().clone()` instead of re-bit-packing all polynomials via `pack_public_parameters`, and populated `verified_pp_cache` after computing `parameter_set_digest`.
  > - `encaps_decaps.rs`, `collaborators.rs`:
  >   - Reused `enc_out.capsule.packed_components().clone()` in `execute_encapsulate_inner` instead of re-compressing/re-packing the capsule via `pack_capsule`.
  >   - Removed redundant `self.engine.check_credential` and `self.engine.check_capsule` calls before `self.engine.decapsulate` in `execute_decapsulate_inner` (`C12MpKemEngine::decapsulate` already executes `recover_and_verify_fo_seed`, which runs `check_credential_impl` + `e · c_a` + 0-byte FO re-encryption `synthesize_fo_capsule` + constant-time `(c_a, c_u)` check before key derivation). Previously, each `decapsulate` executed `check_credential` **3×** and FO re-encryption **2×**; now both execute **1×**. Extended `classify_check_credential_error` exhaustively to map `C12MpKemError::FoCapsuleCheckFailed` to `C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch`.
  >
  > ### 2. Measurements Before vs After (`target/nextest/measure/measure.tsv` & `test.log`)
  >
  > - **Before run ID:** `a202d74a-e2a1-4b8c-b642-01d2077c3eb5` (`test.log` baseline)
  > - **After run ID:** `2f971adc-37c5-40ef-a566-e4881f5f7f8f` (`cargo nextest run -p concrete-kem-c12-mp-cat5 --profile measure concrete::`, 16 tests)
  > - **Budgets:** `perTestSeconds = 30`, `peakMemoryMiB = 512`, `cap_bytes = 2_147_483_648` (`capped = no` on every finished test; max observed peak memory `25.63 MiB`, well within budget).
  >
  > | Test (`concrete::*`) | Cost kind | Before (`elapsed_ms` / nextest) | After (`elapsed_ms` / nextest) | After `peak_bytes` | `capped` / `exit` | Delta |
  > |---|---|---:|---:|---:|---|---:|
  > | `test_contracts_and_telemetry::call_kem_dispatch_emits_secret_free_tracing_span_and_outcome_events` | time (reference, 1 `setup`) | `20_700 ms` (`20.792s`) | `8_095 ms` (`9.061s`) | `11_280_384` | `no` / `0` | `-60.9%` |
  > | `test_contracts_and_telemetry::concrete_passes_kem_port_consumer_contract_runner` | time (reference) | `27_030 ms` (`27.136s`) | `15_922 ms` (`16.888s`) | `14_376_960` | `no` / `0` | `-41.1%` |
  > | `test_reissue_and_kem::reissue_enforces_refusals_recovery_and_constant_size_multi_hop_resale_and_grant` | time (`> 30s`) | `78_566 ms` (`78.684s`) | `66_660 ms` (`67.625s`) | `16_084_992` | `no` / `0` | `-15.2%` (`-11.9s`) |
  > | `test_profiles_e93_e94::planted_bezout_ntt_cat5_profile_completes_full_lifecycle` | time (`> 30s`) | `85_840 ms` (`85.903s`) | `72_232 ms` (`73.198s`) | `25_632_768` | `no` / `0` | `-15.9%` (`-13.6s`) |
  > | `test_encaps_decaps::encapsulate_and_decapsulate_enforce_refusals_and_multi_holder_key_agreement` | time (`> 30s`) | `94_514 ms` (`94.626s`) | `74_252 ms` (`75.218s`) | `16_277_504` | `no` / `0` | `-21.4%` (`-20.3s`) |
  > | `test_profiles_e93_e94::cauchy_schwarz_cat5_profile_completes_full_lifecycle` | time (`> 30s`) | `110_382 ms` (`110.481s`) | `90_187 ms` (`91.154s`) | `23_269_376` | `no` / `0` | `-18.3%` (`-20.2s`) |
  > | `test_setup_and_issue::setup_and_issue_lifecycle_determinism_refusals_and_single_use_recovery` | time (`> 30s`) | `118_578 ms` (`118.873s`) | `113_679 ms` (`114.645s`) | `19_668_992` | `no` / `0` | `-4.1%` (`-4.9s`) |
  > | `test_contracts_and_telemetry::concrete_passes_kem_port_producer_contract_runner` | did not finish (`TIMEOUT > 120s`) | `TIMEOUT [120.275s]` | `TIMEOUT [120.028s]` | — | killed at 120s limit | still > 120s |
  >
  > #### Microbenchmark Evidence (`cargo bench -p concrete-kem-c12-mp-cat5 --all-features --bench concrete -- --quick`, `opt-level = 3`)
  > - `concrete_kem_c12_mp_cat5/setup_publisher_derived`: `684.21 ms`
  > - `concrete_kem_c12_mp_cat5/issue_mint`: **`3.0601 s`** (single Cat5 `issue` even at `opt-level = 3`!)
  > - `concrete_kem_c12_mp_cat5/reissue_resale`: `538.10 ms`
  > - `concrete_kem_c12_mp_cat5/encapsulate_o1`: `128.64 ms`
  > - `concrete_kem_c12_mp_cat5/decapsulate_fo_zero_byte`: `316.48 ms`
  >
  > ### 3. Remaining Over-Budget / Timed-Out Tests & Irreducible Cross-Package Root Causes
  >
  > All 6 remaining over-budget tests exercise mandatory Category 5 `E93` / `E94` (`CD-08`, `CR-08`, `R01`, `R09`) `issue` preimage sampling at full Category 5 lattice dimensions (`d = 256`, `ν ∈ {10, 11, 12}`, `τ ∈ {4, 5}`, `w ∈ {40, 48, 55}`, `μ₀ ∈ {60, 72, 77}`) with minimum valid sample/case counts (`cases_per_scope = 1` on `run_kem_producer_contract`, where `0` is refused with `ZeroCasesRequested`):
  >
  > 1. **`packages/lattice-capability/src/discrete_gaussian` (`gaussian_samplers.rs`, `interface.rs`)** — *Primary bottleneck (~75%+ of `issue`)*:
  >    - `WIDE_REJECTION_TRIAL_BUDGET = 104` constant-time oblivious trials per coefficient in `draw_wide_rejection_offset`, each scanning 320 `u128` CDF buckets and calling `ct_exp_neg_q127`. A single Cat5 `issue` samples `w + 2ν = 60..77` fine-grid polynomials (`15,360..19,712` coefficients) at `width = 2^30`, executing **`1.60M – 2.05M` `ct_exp_neg_q127` calls, `511M – 656M` 128-bit bucket comparisons, and `90 – 115 MiB` of SHAKE256 output per single `issue`**.
  >    - `draw_coset_direct_cdf_offset` evaluates `ct_exp_neg_q118` + `U384` division across `~161` CDF points per coefficient for all `60..77` rounding polynomials (`2.47M – 3.17M` `ct_exp_neg_q118` + `U384` divisions per single `issue`).
  > 2. **`packages/lattice-capability/src/mp12_trapdoor` (`perturbation_cholesky.rs`, `cholesky_plan.rs`, `online_sample_d.rs`, `sample_g.rs`)**:
  >    - `sample_perturbation_from_seed_bytes` recomputes the entire `build_schur_cholesky_plan_q30` (`2ν·w = 800..1,210` Q30 FFTs + `128` Hermitian `(2ν)×(2ν)` Cholesky factorizations) on every `sample_d` call.
  >    - `complete_sample_d_from_seed_bytes` multiplies `R_0 * z` via **`2ν·w = 800..1,210` calls to `signed_negacyclic_mul`** instead of CRT-NTT.
  > 3. **`packages/lattice-capability/src/ntt_ring` (`ring_ops.rs`)**:
  >    - `signed_negacyclic_mul_impl` uses schoolbook `O(d²)` (`256 × 256 = 65,536` checked `i128` multiply-adds per polynomial pair → **`52.4M – 79.3M` checked `i128` MACs per single `issue`**) instead of CRT-NTT `O(d log d)`.
  > 4. **Workspace `Cargo.toml` (owner-owned build profile)**:
  >    - No `[profile.test.package.lattice-capability]` optimization (`opt-level = 2` or `3`) is configured, so all heavy Category 5 lattice arithmetic runs at `opt-level = 0` (~18–21× slower than `opt-level = 3`, where a full `run_kem_producer_contract` lifecycle takes `~9.2s` instead of `>120s`).
  > 5. **`packages/kem-port/src/call` (`mock_producer_contract_lifecycle.rs`)**:
  >    - With minimum valid `cases_per_scope = 1`, `run_setup_and_issue_checks` unconditionally runs **2 full `issue` calls** (`Mint` + `Replacement`) plus `1 setup + 3 reissue + 1 encapsulate + 2 decapsulate` in a single test, totaling `~135–150s` at `opt-level = 0` against nextest's `120s` hard timeout.
  >
  > ### 6. Routes
  >
  > - **Owner queue** ← Decision on either:
  >   1. Adding `[profile.test.package.lattice-capability] opt-level = 2` (or `3`) in workspace `Cargo.toml` (reducing `run_kem_producer_contract` from `>120s` to `~9.2s` and all 6 Category 5 tests well inside the `30s` budget without relaxing any test or exception), **or**
  >   2. Budget / timeout exceptions in `.agent/orchestrate/settings.json` and `.config/nextest.toml` for the 6 Category 5 `E93` / `E94` (`CD-08`, `CR-08`, `R01`, `R09`) tests listed in Section 2, **or**
  >   3. Releasing a proposed correction against `lattice-capability/{discrete_gaussian, mp12_trapdoor, ntt_ring}` for the algorithmic hotspots in Section 3.

- **Blocks:** `packages/concrete-kem-c12-mp-cat5/src/concrete` (`concrete-kem-c12-mp-cat5/concrete`, worktree `.agent/worktrees/impl-kem-c12-mp-cat5-concrete`)
- **Status:** `open`
- **Resolution:** pending owner decision
