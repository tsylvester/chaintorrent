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
- **Status:** `released`
- **Resolution:** owner root-cause diagnosis and 10-step `PROVING_NONCE_CACHE` + temporary-matrix disposal fix provided below (`loopBound` reset for `test-failure`).

## Root cause (one cause behind both tests)

Taking the output literally: `memory allocation of 7798784 bytes failed` means the whole test process aborted with no memory left.

- **What failed to allocate.** 7,798,784 = 256 × (119 × 256) × 1 byte. That is the `AbdlopProjectionMatrix` (the projection challenge matrix) for the Cat3 presets, where `m1` = 7 + 88 + 16 + 1 + 7 = 119. It is created fresh on every proving attempt. It was just the next allocation when memory ran out; it is not what used the memory up.
- **What used the memory.** In Regime A, every fixture holds a fully expanded ABDLOP matrix. Each entry costs about 24 KB: an 8 KB CRT coefficient element plus a 16 KB CRT NTT element pair. That makes:

  | Preset | Matrix size (n × m1) | Approximate size |
  |---|---|---|
  | `SubgaussianCat3RegimeA` | 131 × 119 | 377 MB |
  | `SubgaussianCat5RegimeA` | 154 × 146 | 543 MB |
  | `CauchySchwarzCat5RegimeA` | 177 × 179 | 765 MB |

Three pieces of the folder's own test-support code multiply those sizes:

1. **`mock_seeded.rs` keeps every fixture for the whole test run.** `SEEDED_FIXTURE_CACHE` is a global map with no limit. It stores a clone of each fixture it builds (`guard.insert(key, built.clone())`) and returns a clone on every lookup (`existing.clone()`). So each Regime A fixture exists at least twice. Lookup and build also happen under separate locks, so two tests asking for the same fixture at the same time both build it.
2. **`mock_conformance_laws.rs` keeps two extra matrices per case.** `verify_fixture_determinism_and_round_trip` builds `pp1` and `pp2` (two full matrix expansions) while the fixture's own copy is still alive.
3. **The conformance runner keeps its regression cases until the end.** It only borrows `payload`, so the 765 MB `CauchySchwarzCat5RegimeA` regression fixture stays alive through every preset.

In `conformance_runner_passes_all_eight_laws_across_cat3_and_cat5_regimes_and_alt_d` this adds up to about 4.6 GB at peak and about 3 GB that is never freed. At the same moment `test_wire` and `test_prove_and_wire` were building their own Cat3A fixtures, and memory ran out. `conformance_runner_detects_zero_sample_count_and_counterfactual_law_violations` uses only Cat3B. It was slow (over 60 s, from the fixture's proving retry loop) but it was a victim of the abort, not the cause.

**Classification:** a source defect in the test-support code, against `BRANCH-CONFORMANCE-SUCCESS`. That branch says the runner returns `Ok(Lnp22VeProverConformanceSuccessReturn { cases_verified })`, but instead the process aborts. No test assertion and no module-documentation statement is at fault. No other folder needs an edit.

**Evidence of failure:** the existing `test_conformance` tests fail now, which counts as the RED proof. No new test is needed.

## Dispositions (severity: high — the abort blocks the folder's whole test run)

### `mock_seeded.rs` — keep a nonce per fixture key instead of the whole fixture

The fixture builder's proving is deterministic, so remembering the first accepted nonce lets a rebuild skip the failed attempts and produce the identical fixture. The map then holds 8 bytes per key instead of a fixture, and nothing is cloned.

1. Replace
```rust
type SeededFixtureCacheMap =
    HashMap<(Lnp22VeSeededDeliveryFixtureParams, bool), Lnp22VeSeededDeliveryFixture>;

static SEEDED_FIXTURE_CACHE: OnceLock<Mutex<SeededFixtureCacheMap>> = OnceLock::new();
```
with
```rust
type ProvingNonceCacheMap = HashMap<(Lnp22VeSeededDeliveryFixtureParams, bool), u64>;

/// First accepted transcript-context nonce per seeded fixture key, retaining `8` bytes per key and never a fixture.
static PROVING_NONCE_CACHE: OnceLock<Mutex<ProvingNonceCacheMap>> = OnceLock::new();
```
2. Replace
```rust
    let base_ctx = transcript_context.clone();
    let mut proved_opt = None;
    for nonce in 0..4_096_u64 {
```
with
```rust
    let base_ctx = transcript_context.clone();
    let nonce_cache = PROVING_NONCE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let nonce_key = (params, use_planted_bezout);
    let first_nonce = nonce_cache
        .lock()
        .ok()
        .and_then(|guard| guard.get(&nonce_key).copied())
        .unwrap_or(0);
    let mut proved_opt = None;
    for nonce in first_nonce..4_096_u64 {
```
3. Replace
```rust
            transcript_context = cand_ctx;
            proved_opt = Some(ok);
            break;
```
with
```rust
            transcript_context = cand_ctx;
            proved_opt = Some(ok);
            if let Ok(mut guard) = nonce_cache.lock() {
                guard.insert(nonce_key, nonce);
            }
            break;
```
4. Delete the whole `fn cached_or_build_fixture(...) { ... built }` (lines 516–532). Then make three call-site replacements:
   - `    cached_or_build_fixture(params, false)\n}` with `    build_uncached_fixture(params, false)\n}`
   - `    let fixture = cached_or_build_fixture(params, false);` with `    let fixture = build_uncached_fixture(params, false);`
   - `    cached_or_build_fixture(params, true)` with `    build_uncached_fixture(params, true)`

### `mock_conformance_laws.rs` — hold one temporary matrix at a time, and free regression cases as they finish

5. Replace lines 90–138, from `    // Law 1: PublicParametersAndStatementDeterminism` through the closing `    }` of `if pp1 != pp2 { ... }`, with:
```rust
    // Law 1: PublicParametersAndStatementDeterminism — each preparation (with and without the receipt) must equal the
    // fixture's reference parameters and is released before the next expansion.
    for parameter_set_product in [Some(&fixture.parameter_set_product), None] {
        let prepared = capability
            .prepare_public_parameters(
                PreparePublicParametersParams {
                    parameters: ps.clone(),
                },
                PreparePublicParametersPayload {
                    c12_public_parameters: &fixture.c12_public_parameters,
                    parameter_set_product,
                },
            )
            .map_err(|e| {
                op_err(
                    Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
                    preset,
                    purpose,
                    sample_index,
                    e,
                )
            })?
            .public_parameters;
        if prepared != fixture.public_parameters {
            return Err(law_err(
                Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
                preset,
                purpose,
                sample_index,
            ));
        }
    }
```
6. Replace `                public_parameters: &pp1,\n                statement_product: &fixture.statement_product,` with `                public_parameters: &fixture.public_parameters,\n                statement_product: &fixture.statement_product,`
7. Replace `                public_parameters: &pp1,\n                prepared_statement: &st1,` with `                public_parameters: &fixture.public_parameters,\n                prepared_statement: &st1,`
8. Replace `    payload: &Lnp22VeProverConformancePayload,` with `    payload: Lnp22VeProverConformancePayload,`
9. Replace `    for (idx, reg) in payload.regression_cases.iter().enumerate() {` with `    for (idx, reg) in payload.regression_cases.into_iter().enumerate() {`

### `mock_conformance.rs`

10. Replace `    verify_all_lnp22_ve_prover_conformance_laws(deps.capability, params, &payload)` with `    verify_all_lnp22_ve_prover_conformance_laws(deps.capability, params, payload)`

After these edits, the peak for the full-laws test drops from about 4.6 GB to about 1.5 GB (the 765 MB regression fixture plus one 765 MB temporary). Nothing large is kept between cases or between tests.
