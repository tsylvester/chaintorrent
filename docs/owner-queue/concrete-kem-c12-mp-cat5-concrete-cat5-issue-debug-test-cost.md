# Category 5 `issue` debug-profile test cost and 120s producer-contract timeout on `concrete-kem-c12-mp-cat5/concrete`

- **Kind:** proposed correction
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

- **Blocks:** `packages/concrete-kem-c12-mp-cat5/src/concrete` (`concrete-kem-c12-mp-cat5/concrete`, worktree `.agent/worktrees/impl-kem-c12-mp-cat5-concrete`), `packages/lattice-capability/src/ntt_ring`, `packages/lattice-capability/src/mp12_trapdoor`
- **Status:** `released`
- **Resolution:** owner solution provided in `## Solution` (workspace `Cargo.toml` `[profile.test.package.lattice-capability]` and `[profile.test.package."*"]` `opt-level = 3`, plus CRT-NTT `signed_negacyclic_mul` and `signed_negacyclic_inner_product` in `lattice-capability/ntt_ring` and `signed_negacyclic_inner_product` in `lattice-capability/mp12_trapdoor`)

## Problem

Seven `concrete-kem-c12-mp-cat5/concrete` tests break the 30 s budget: six run 67 s to 114 s, and the producer-contract test is killed at the 120 s limit. All of them run Category 5 `issue`. The time comes from two things:
- The test build compiles everything unoptimized. That includes the lattice arithmetic in `lattice-capability` and the third-party crates it uses: `tiny-keccak` (SHAKE256) and `subtle`.
- `complete_sample_d` computes `R_0 · z` with 800 to 1,210 separate calls to `signed_negacyclic_mul` per `issue`. Each call is a direct O(d²) convolution: 65,536 checked `i128` multiply-adds. `ntt_ring` already has a 4-prime CRT-NTT whose range (product of the primes above 2^239) holds these exact integer results with a wide margin. The largest possible inner-product coefficient is below 2^140.

## Solution

**Build profile.** The workspace `Cargo.toml` gets `[profile.test.package.lattice-capability]` and `[profile.test.package."*"]`, each holding only `opt-level = 3`. Both are needed: the second covers only crates that are not workspace members, so it misses `lattice-capability`, and the first misses `tiny-keccak` and `subtle`. `debug-assertions` and `overflow-checks` stay on.

**`lattice-capability/ntt_ring` computes exact signed products through the CRT-NTT.**
- `signed_negacyclic_mul` takes its signed inputs into the four 60-bit CRT limbs. It multiplies them slot by slot, runs the inverse transform, and rebuilds each exact coefficient with Garner reconstruction before narrowing to `i64`.
- A new capability method, `signed_negacyclic_inner_product`, computes Σ aᵢ·bᵢ the same way: one forward transform per input polynomial, slot-wise multiply-accumulate, one inverse transform.
- The module documentation's description of the method and the condition of `BRANCH-SIGNED-MUL-OVERFLOW` change. The error fires at the lowest output index whose exact coefficient lies outside `(-i64::MAX)..=i64::MAX`. The new method gets matching branches.
- The folder gets the builders, tests with `Covers:` tags, and a microbenchmark for each changed path.

**`lattice-capability/mp12_trapdoor` uses the new method.** `complete_sample_d_from_seed_bytes` computes each row of `R_0 · z` with one `signed_negacyclic_inner_product` call. So `z` is transformed once per column instead of once per product. Its module documentation names the new dependency.

**How it is carried out.** The owner-queue item holds these two `lattice-capability` changes as its proposed correction, with status `released`:
1. The `correction` role writes the module-documentation changes for `ntt_ring` and `mp12_trapdoor`.
2. The build view implements both folders against them.
3. After those commits land, together with the `Cargo.toml` change, orchestrate re-measures `concrete-kem-c12-mp-cat5/concrete`.

## Proof

Orchestrate's measuring run proves the solution when:
- all 16 `concrete::*` tests finish within 30 s and 512 MiB, with none stopped at the time limit or the memory cap, and every test and `Covers:` tag is still there;
- every `ntt_ring` and `mp12_trapdoor` test still passes;
- the new microbenchmarks show the speedup.

## What stays as it is, because it is not redundant

- **The Gaussian sampler.** CR-07 requires that its timing, memory access and SHAKE256 output length never depend on secrets. That is why it always runs 104 trials and scans all 320 buckets, which a cheaper access pattern would leak. Each rounding coefficient has its own center, so its weights cannot be reused.
- **The Cholesky plan.** It is built once per `issue`, not repeated within one. Reusing it across calls would mean keeping trapdoor-derived matrices outside the secret's protected storage between calls. The only alternative is adding several megabytes of them to the issuance secret's versioned format.
- **The two `issue` calls in the kem-port producer runner.** `Mint` and `Replacement` are separate delivery purposes, and each must be tested.
- **No budget exceptions and no longer time limits.**
