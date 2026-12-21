//! `[MP12]` gadget-trapdoor generation, perturbation sampling, and planted-Bézout hint-column algebraic capability over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`crate::ntt_ring`], and [`crate::discrete_gaussian`].
//!
//! This algebraic-capability folder sits inside `lattice-capability` strictly below post-quantum and `Alternative D` concrete packages and `adapter-chain-pq` (excluded from shared-product, `*-port`, and workflow-orchestrator packages), carrying zero `pairing-capability` or process-boundary port dependency and never sending raw algebraic values across a family boundary outside an owning product wrapper's canonical encoding.
//!
//! Algebraic, constant-time, and custody rationales:
//! - Hermite-normal-form `[MP12]` (`E78`) `G`-trapdoor over `R_p = Z_p[X]/(X^d + 1)` with arbitrary integer gadget base `2 <= b < p`:
//!   for any prime `p` admitted by `PrimeRingDescriptor` (`p ≡ 5 mod 8` CRT-lifted or `d | (p - 1)` incomplete-NTT-native) and any integer base `2 <= b < p`, primality precludes `b^τ = p` for `τ >= 2`, fixing a unique digit count `τ >= 2` with `b^{τ - 1} < p < b^τ` across power-of-two (`E93` `b ∈ {64, 128, 256}`, `E94` `b = 512`) and non-power-of-two (`E94` `b = 609`) bases alike.
//!   Structuring `A_0 = [I_ν | A'_bar | G - A_bar * R_0] ∈ R_p^{ν × μ_0}` (`A_bar = [I_ν | A'_bar] ∈ R_p^{ν × 2ν}`, `G = I_ν ⊗ [1, b, ..., b^{τ - 1}] ∈ R_p^{ν × ν τ}`, `μ_0 = ν * (2 + τ)`) preserves the leading `I_ν` identity prefix needed for downstream `a_head = (u - A_{rest} * e_{rest}) mod^± p` credential compression (`S44`, `E93`) while satisfying `A_0 * [R_0; I_w] ≡ G (mod p)` (`w = ν * τ`).
//! - Immediate `R_Z` and `z_{rand}` erasure across both 2-column kernel-hint constructions (`CR-07`, `CR-08`, `S36`, `S45`, `E93`, `E94`):
//!   under `R_Z`-erased linear hints (`A_1 = -A_0 * R_Z mod p`, exact integer `z_top = R_Z * [2; m_2] ∈ R^{μ_0}` with `A * (z_top, 2, m_2) ≡ 0 mod p`), retaining `R_Z` would expose the Rényi-shift trapdoor connecting `A_1^T s` to `A_0^T s`; scrubbing and dropping `R_Z` inside hint generation ensures neither `T_0` nor any returned value ever holds `R_Z`.
//!   Under Planted-Bézout `(1 + f g, f)` hints (`d = (d̃, 1 + f g, f) ∈ R^{μ_0 + 2}`, `a_{μ_0 + 1} = -A_0 d̃ + f z_{rand} mod p`, `a_{μ_0 + 2} = g A_0 d̃ - (1 + f g) z_{rand} mod p`), `gcd_R(1 + f g, f) = 1` makes `(a_{μ_0 + 1}, a_{μ_0 + 2})` exact-uniform modulo `p` subject to `A * d ≡ 0 (mod p)` with short kernel norm (`‖d‖_2 ≈ 40`), padding `R_0` implicitly with `0_{2 × w}` preserves `s_1([R_0; 0]) = s_1(R_0)` (`E78` §5.1), evaluating the self-adjoint Gram polynomial `g_d = ∑_j σ_{-1}(d_j) * d_j` at cyclotomic roots via a compile-time `Q30` integer cosine table verifies strict positivity and optional spectral-ratio bounds with zero floating-point, and scrubbing `z_{rand}` in place leaves only public hint material.
//! - Pure-integer `SampleG` and canonical-embedding Schur-complement `SampleD` perturbation sampling (`E78` Theorem 4.1 & Algorithm 3, `[Pei10]` Theorem 3.1):
//!   in the scalar gadget kernel basis `S_τ` of `Λ^⊥([1, b, ..., b^{τ - 1}])`, forward Gram–Schmidt norms satisfy `‖s̃_j‖_2^2 = D_{j + 1} / D_j <= b^2 + 1` (`0 <= j < τ - 1`, `D_j = ∑_{m = 0}^j b^{2 m}`) and `‖s̃_{τ - 1}‖_2^2 = p^2 / D_{τ - 1} < b^2`, while backward nearest-plane coset centers cancel intermediate denominators identically to `-u / p` at `j = τ - 1` and `(b^{j + 1} h_j - D_j c_{j + 1}) / D_{j + 1}` for `j < τ - 1`, executing `SampleG` through `u128::isqrt` rational step widths and exact integer `RationalCosetCenter` draws with zero IEEE-754 arithmetic.
//!   For `SampleD` covariance `Σ_p = s^2 I_{μ_0} - σ_G^2 [R_0; I_w] [R_0^* | I_w]` (`R_0^*` applying `σ_{-1}` entrywise transposed), taking the block Schur complement of `(s'^2 - σ_G^2) I_w` (`s'^2 = s^2 - r^2`, rounding width `r = 4 > η_{2^{-256}}(Z) / √(2π)`) diagonalizes the `w`-column block and reduces the remaining `(2ν) × (2ν)` matrix `Σ'_{1|2} = s'^2 I_{2ν} - (s'^2 σ_G^2 / (s'^2 - σ_G^2)) R_0 R_0^*` into `d / 2` independent `(2ν) × (2ν)` Hermitian Cholesky factors in `Q30` fixed-point across the conjugate root pairs of `X^d + 1 = 0`, convolving `2^{30}`-width fine-grid Gaussians with `r = 4` direct-CDF coset rounding while evaluating each of the `2ν` rows of exact signed `R_0 * z` via one `ILatticeRingCapability::signed_negacyclic_inner_product` `4`-limb CRT-NTT call (`z` transformed once per column per row) in `O(ν^3 d + ν τ d log d)` integer operations.
//! - Move-only single-use perturbation custody and pre-effect single-use coin recovery (`CR-07`, `CD-08`):
//!   reusing an offline perturbation `(p_1, p_2)` or its sampling randomness across distinct syndromes `u != u'` would expose `[R_0; I_w] * (z - z')` in the skewed trapdoor subspace (`E78` §5.4).
//!   Offline `Mp12Perturbation` therefore omits `Clone` and `Copy` and zeroizes on drop, perturbation and `SampleD` operations consume move-only `SingleUseWrapper` sampling coins via `SingleUseCommitMode::OutputEmission` only after every descriptor, spectral, and syndrome check succeeds (returning unconsumed `SingleUseWrapper` and `Mp12Perturbation` values by move inside typed recovery errors on any refusal), and `Mp12TrapdoorSecret` (`T_0`) packs under `SecretMaterialKind::IssuanceSecret` into `SecretWrapper` and non-consumingly borrow-inspected `SingleUseWrapper` custody.
//!
//! Requirements:
//! - `CR-07@v2`
//! - `CR-08@v2`
//! - `E93`
//! - `E94`
//!
//! Architectural surface and owned types:
//! - Bounds and verified preset constants (`E78`, `E93`, `E94`):
//!   `TRAPDOOR_SEED_A_BAR_BYTE_LENGTH` (`32`), `MIN_TRAPDOOR_RANK` (`1`), `MAX_TRAPDOOR_RANK` (`63`),
//!   `MIN_GADGET_BASE` (`2`), `MAX_GADGET_BASE` (`1_048_576`, `1_u64 << 20`), `HINT_COLUMN_COUNT` (`2`),
//!   `SMOOTHING_STD_NUMERATOR` (`3_016`), `SMOOTHING_STD_DENOMINATOR` (`1_000`),
//!   `PERTURBATION_ROUNDING_STD_NUMERATOR` (`4`), `PERTURBATION_ROUNDING_STD_DENOMINATOR` (`1`),
//!   `PERTURBATION_FINE_GRID_SHIFT` (`30`), `SAMPLE_G_WIDTH_SCALE` (`100_000_000`),
//!   `MAX_SPECTRAL_RATIO_DENOMINATOR` (`1_000_000`), `DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_NUMERATOR` (`3`),
//!   `DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_DENOMINATOR` (`2`), `MAX_BEZOUT_SPECTRAL_TRIALS` (`256`),
//!   `MAX_TRAPDOOR_COEFF_ABS_BOUND` (`16_384`, `1_u64 << 14`, bounding `R_0` and `R_Z` coefficient magnitudes so `Q30` cyclotomic slot evaluations fit without `i64`/`u128` overflow and packed `2ν × w` `T_0` payloads stay within `MAX_SECRET_BYTE_LENGTH`),
//!   `DEFAULT_M2_CONST_COEFF` (`1`), `DEFAULT_M2_X_COEFF` (`2`), and `PACKED_TRAPDOOR_MAGIC` (`*b"CTMP12T1"`).
//! - Closed identifiers and bounded distribution descriptor (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `Mp12TrapdoorDistributionKind` (`ZeroCenteredGaussian`, `CenteredBinomialEta2`, `UniformTernary`) with `Mp12TrapdoorDistributionKind::ALL` in strictly ascending `Ord` and `tag` order, `name(self) -> &'static str` (`"zero_centered_gaussian"`, `"centered_binomial_eta2"`, `"uniform_ternary"`), `tag(self) -> u8` (`1_u8..=3_u8`), `try_from_name(name: &str) -> Mp12TrapdoorDistributionKindTryFromNameReturn`, and `TryFrom<&str> for Mp12TrapdoorDistributionKind`, paired with `Mp12TrapdoorDistribution` (`ZeroCenteredGaussian { width: GaussianWidth }`, `CenteredBinomialEta2`, `UniformTernary`) exposing `kind(&self) -> Mp12TrapdoorDistributionKind` and `coefficient_tail_bound(&self) -> u64`.
//!   - `Mp12HintColumnKind` (`ErasedRzLinearHint`, `PlantedBezoutHint`) with `Mp12HintColumnKind::ALL` in strictly ascending `Ord` and `tag` order, `name(self) -> &'static str` (`"erased_rz_linear_hint"`, `"planted_bezout_hint"`), `tag(self) -> u8` (`1_u8`, `2_u8`), `try_from_name(name: &str) -> Mp12HintColumnKindTryFromNameReturn`, and `TryFrom<&str> for Mp12HintColumnKind`.
//! - Validated gadget, parity-matrix, hint-bundle, secret-trapdoor, and move-only perturbation value objects:
//!   - `Mp12GadgetDescriptor` (`Clone`, `Debug`, `PartialEq`, `Eq`, constructed exclusively via `Mp12GadgetDescriptor::try_new(params: Mp12GadgetDescriptorConstructorParams) -> Mp12GadgetDescriptorTryNewReturn`, exposing `ring(&self) -> &PrimeRingDescriptor`, `degree(&self) -> CyclotomicDegree`, `module_rank(&self) -> usize`, `gadget_base(&self) -> u64`, `gadget_digits(&self) -> usize`, `semi_random_columns(&self) -> usize`, `gadget_columns(&self) -> usize`, `base_columns(&self) -> usize`, `extended_columns(&self) -> usize`, and `gadget_powers(&self) -> &[u64]`).
//!   - `SpectralRatioBound` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `gcd`-canonicalized rational ceiling `numerator / denominator >= 1` on `max_k g_d(ζ_k) / min_k g_d(ζ_k)` with `denominator` in `1..=MAX_SPECTRAL_RATIO_DENOMINATOR`, constructed exclusively via `SpectralRatioBound::try_new(params: SpectralRatioBoundConstructorParams) -> SpectralRatioBoundTryNewReturn`, exposing `numerator(&self) -> u64` and `denominator(&self) -> u64`).
//!   - `Mp12PublicParityMatrix` (`A_0 = [I_ν | A'_bar | A_{gad}] ∈ R_p^{ν × μ_0}`, constructed exclusively via `Mp12PublicParityMatrix::try_new(params: Mp12PublicParityMatrixConstructorParams) -> Mp12PublicParityMatrixTryNewReturn`, exposing `descriptor(&self) -> &Mp12GadgetDescriptor`, `seed_a_bar(&self) -> &[u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH]`, `a_bar_prime_rows(&self) -> &[Vec<RingPolynomial>]`, `a_gadget_rows(&self) -> &[Vec<RingPolynomial>]`, `a_bar_prime_row(&self, row: usize) -> Option<&[RingPolynomial]>`, and `a_gadget_row(&self, row: usize) -> Option<&[RingPolynomial]>`).
//!   - `Mp12TrapdoorSecret` (`T_0`, `!Copy`, `Clone`, private `r0_rows: Vec<Vec<SignedPolynomial>>` of shape `2ν × w` and private `max_slot_s1_squared_q30: u128` scrubbed via `zeroize::Zeroize` on `Drop`, constructed exclusively via `Mp12TrapdoorSecret::try_new(params: Mp12TrapdoorSecretConstructorParams) -> Mp12TrapdoorSecretTryNewReturn`, exposing `descriptor(&self) -> &Mp12GadgetDescriptor`, `distribution(&self) -> &Mp12TrapdoorDistribution`, `seed_a_bar(&self) -> &[u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH]`, `r0_rows(&self) -> &[Vec<SignedPolynomial>]`, and `max_slot_s1_squared_q30(&self) -> u128`, rendering non-secret descriptor and distribution metadata alone in `Debug`/`Display`, and implementing `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`).
//!   - `Mp12Perturbation` (offline `[MP12]` Algorithm 3 state `(p_1, p_2, w_bar, w_gadget)`, strictly move-only `!Clone` and `!Copy`, scrubbed via `zeroize::Zeroize` on `Drop`, constructed exclusively via `Mp12Perturbation::try_new(params: Mp12PerturbationConstructorParams) -> Mp12PerturbationTryNewReturn`, exposing `descriptor(&self) -> &Mp12GadgetDescriptor`, `target_width(&self) -> GaussianWidth`, `gadget_width(&self) -> GaussianWidth`, `p1(&self) -> &[SignedPolynomial]`, `p2(&self) -> &[SignedPolynomial]`, `w_bar(&self) -> &[RingPolynomial]`, and `w_gadget(&self) -> &[RingPolynomial]`, redacting secret perturbation polynomials in `Debug`/`Display`, and implementing `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`).
//!   - `Mp12ErasedRzHintBundle` (`A_1 ∈ R_p^{ν × 2}`, exact integer `z_top ∈ R^{μ_0}`, and `m2 ∈ R` with zero `R_Z` retention, constructed exclusively via `Mp12ErasedRzHintBundle::try_new`) and `Mp12PlantedBezoutHintBundle` (`A_1 ∈ R_p^{ν × 2}`, `d_tilde ∈ R^{μ_0}`, `bezout_one_plus_fg ∈ R`, `bezout_f ∈ R`, and self-adjoint `gram_polynomial ∈ R` with zero `z_{rand}` retention, constructed exclusively via `Mp12PlantedBezoutHintBundle::try_new`), paired with `Mp12HintBundleRef<'a>` (`ErasedRz(&'a Mp12ErasedRzHintBundle)`, `PlantedBezout(&'a Mp12PlantedBezoutHintBundle)`).
//!   - Behind `#[cfg(test)]`, private bounded per-thread `Drop` and erasure observers for `Mp12TrapdoorSecret`, `Mp12Perturbation`, and transient `R_Z` / `z_{rand}` hint-generation buffers are gated by per-observer thread-local `std::cell::Cell<bool>` flags initialized to `false`: each `observe_*` hook returns immediately without recording when disarmed, arming clears only the target store, sets its flag to `true`, and returns an RAII guard whose `Drop` disarms the flag and empties the store (including on failure or panic unwind), and bounded snapshot stores record only the post-scrub summary read by the armed assertion so tests that do not arm an observer retain zero snapshots.
//! - Cohesive algebraic-capability trait `IMp12TrapdoorCapability: Send + Sync` (implemented by `Mp12TrapdoorEngine<R, G>` generic over `R: ILatticeRingCapability` and `G: IDiscreteGaussianCapability`, constructed via `Mp12TrapdoorEngine::new(params: Mp12TrapdoorEngineConstructorParams<R, G>) -> Mp12TrapdoorEngine<R, G>`) exposing fixed 3-arity methods `(&self, params, payload) -> <Method>Return` with checked integer arithmetic and zero numeric `as` casts:
//!   - HNF parity-matrix expansion, `GenTrap`, 2-column hint generation, and algebraic relation checks: `expand_a_bar_prime`, `gen_trap`, `generate_erased_rz_hint_columns`, `plant_bezout_hint_columns`, `verify_trapdoor_relation`, and `verify_hint_kernel_relation`;
//!   - Pure-integer gadget preimage and single-use Schur-complement perturbation sampling: `sample_g`, `sample_perturbation`, `complete_sample_d`, `sample_d`, and `sample_d_extended`;
//!   - Custody-protected `SecretWrapper` and non-consumingly borrow-inspected `SingleUseWrapper` `T_0` serialization: `pack_trapdoor_secret`, `unpack_trapdoor_secret`, `pack_single_use_trapdoor_secret`, and `inspect_single_use_trapdoor_secret`.
//! - Secret-free uniquely owned thread-safe error `Mp12TrapdoorError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, zero shared prefix or suffix):
//!   - Local validation, spectral, and relation variants: `UnknownTrapdoorDistributionName`, `UnknownHintColumnKindName`, `RankOutOfBounds`, `GadgetBaseOutOfBounds`, `ExtendedColumnsExceedMaximum`, `SpectralRatioDenominatorOutOfBounds`, `SpectralRatioBelowUnity`, `MatrixRowCountMismatch`, `MatrixColumnCountMismatch`, `GadgetDescriptorMismatch`, `SeedABarMismatch`, `SyndromeLengthMismatch`, `TrapdoorDistributionBoundExceedsMaximum`, `TrapdoorCoefficientOutOfBounds`, `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, `TranscriptContextExceedsMaximum`, `BezoutWeightOutOfBounds`, `BezoutTrialBudgetOutOfBounds`, `SpectralFlatnessTrialBudgetExhausted`, `GadgetWidthBelowSmoothingBound`, `TargetWidthBelowSmoothingBound`, `TrapdoorRelationInvalid`, `HintKernelRelationInvalid`, and `PackedTrapdoorHeaderInvalid`;
//!   - Intact collaborator variants: `LatticeRing(LatticeRingError)`, `DiscreteGaussian(DiscreteGaussianError)`, `SecretWrapper(SecretWrapperError)`, and `SingleUseWrapper(SingleUseWrapperError)`;
//!   - Move-only pre-effect single-use recovery errors: `Mp12SingleUseCoinError` (`reason`, `into_unconsumed_coin`) and `Mp12OnlineSampleError` (`reason`, `into_unconsumed` returning `RecoveredOnlineSampleInputs { perturbation, online_coin }`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, owned-object `<Type>Overrides` (`Default`, omitting handed borrowed references and generic capability handles from their overrides structs), `build_*` builders for every owned struct, value object, params, payload, recovery carrier, and success-return type (handing borrowed references, move-only single-use values where non-defaultable, and generic capability handles ahead of `overrides` in field order), and reusable four-slot algebraic conformance runner `run_mp12_trapdoor_conformance` generic over `C: IMp12TrapdoorCapability` (`Mp12TrapdoorConformanceReturn = Result<Mp12TrapdoorConformanceSuccessReturn, Mp12TrapdoorConformanceError>`) over `Mp12TrapdoorConformanceDeps<'_, C>`, `Mp12TrapdoorConformanceParams`, `Mp12TrapdoorConformancePayload`, `Mp12TrapdoorConformanceRegressionCase`, and closed `Mp12TrapdoorConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`).
//! - External deterministic `criterion` microbenchmark `src/mp12_trapdoor/bench.rs` (`[[bench]] name = "mp12_trapdoor"`, `harness = false`, `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs` and exercising only the public and `test-support` surface) measuring synchronous CPU and throughput across `GenTrap` (`E93` Category 3 `ν ∈ {7, 8}` and Category 5 `ν ∈ {10, 11}` `FiveModEight` primes plus `E94` `b ∈ {512, 609}` `IncompleteNttNative` primes), `R_Z`-erased and Planted-Bézout `(1 + f g, f)` hint-column generation, `SampleG`, offline `sample_perturbation` plus online `complete_sample_d`, single-call `sample_d` and `sample_d_extended`, and `SecretWrapper` / `SingleUseWrapper` `T_0` packing and borrow inspection (`E93`, `E94`).
//!
//! Branches (`Mp12TrapdoorDistributionKind::name`, `tag`, `try_from_name`, and `Mp12TrapdoorDistribution::kind` / `coefficient_tail_bound`):
//! - `BRANCH-TRAPDOOR-DIST-KIND-METADATA`: Condition: any closed `Mp12TrapdoorDistributionKind` variant (`ZeroCenteredGaussian`, `CenteredBinomialEta2`, or `UniformTernary`) is queried for its canonical spelling or nonzero framing tag, or any `Mp12TrapdoorDistribution` variant is queried for `kind` or `coefficient_tail_bound`.
//!   Decision: exhaustive `match` maps the `3` kinds to `("zero_centered_gaussian", 1_u8)`, `("centered_binomial_eta2", 2_u8)`, and `("uniform_ternary", 3_u8)`, and maps `Mp12TrapdoorDistribution` to `(ZeroCenteredGaussian, width.tailcut_abs_bound())`, `(CenteredBinomialEta2, CBD2_ABS_BOUND)`, or `(UniformTernary, TERNARY_ABS_BOUND)`.
//!   Dependency: `GaussianWidth::tailcut_abs_bound`.
//!   Outcome: returns the matched static `&'static str` spelling, `u8` tag, `Mp12TrapdoorDistributionKind`, or exact `u64` coefficient magnitude ceiling.
//! - `BRANCH-TRAPDOOR-DIST-KIND-NAME-KNOWN`: Condition: boundary `name` matches one of the `3` canonical spellings in `Mp12TrapdoorDistributionKind::ALL`.
//!   Decision: total spelling scan matches the unique `Mp12TrapdoorDistributionKind` variant owning `name`.
//!   Dependency: `Mp12TrapdoorDistributionKind::name`.
//!   Outcome: returns `Ok(Mp12TrapdoorDistributionKind)` for `name`.
//! - `BRANCH-TRAPDOOR-DIST-KIND-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `Mp12TrapdoorDistributionKind::ALL`.
//!   Decision: spelling scan exhausts `Mp12TrapdoorDistributionKind::ALL` without match.
//!   Dependency: `Mp12TrapdoorDistributionKind::name`.
//!   Outcome: returns `Err(Mp12TrapdoorError::UnknownTrapdoorDistributionName { unrecognized_name })`.
//!
//! Branches (`Mp12HintColumnKind::name`, `tag`, and `try_from_name`):
//! - `BRANCH-HINT-KIND-METADATA`: Condition: any closed `Mp12HintColumnKind` variant (`ErasedRzLinearHint` or `PlantedBezoutHint`) is queried for its canonical spelling or nonzero framing tag.
//!   Decision: exhaustive `match` maps `ErasedRzLinearHint` to `("erased_rz_linear_hint", 1_u8)` and `PlantedBezoutHint` to `("planted_bezout_hint", 2_u8)`.
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str` spelling or `u8` framing tag.
//! - `BRANCH-HINT-KIND-NAME-KNOWN`: Condition: boundary `name` matches `"erased_rz_linear_hint"` or `"planted_bezout_hint"` in `Mp12HintColumnKind::ALL`.
//!   Decision: total spelling scan matches the unique `Mp12HintColumnKind` variant owning `name`.
//!   Dependency: `Mp12HintColumnKind::name`.
//!   Outcome: returns `Ok(Mp12HintColumnKind)` for `name`.
//! - `BRANCH-HINT-KIND-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `Mp12HintColumnKind::ALL`.
//!   Decision: spelling scan exhausts `Mp12HintColumnKind::ALL` without match.
//!   Dependency: `Mp12HintColumnKind::name`.
//!   Outcome: returns `Err(Mp12TrapdoorError::UnknownHintColumnKindName { unrecognized_name })`.
//!
//! Branches (`Mp12GadgetDescriptor::try_new`):
//! - `BRANCH-GADGET-RANK-OUT-OF-BOUNDS`: Condition: `params.module_rank < MIN_TRAPDOOR_RANK` (`1`) or `params.module_rank > MAX_TRAPDOOR_RANK` (`63`).
//!   Decision: rank range guard refuses zero or over-ceiling module rank `ν` ahead of gadget-base inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(Mp12TrapdoorError::RankOutOfBounds { min_rank: MIN_TRAPDOOR_RANK, max_rank: MAX_TRAPDOOR_RANK, actual_rank: params.module_rank })`.
//! - `BRANCH-GADGET-BASE-OUT-OF-BOUNDS`: Condition: `params.module_rank` lies within `1..=63`, and `params.gadget_base < MIN_GADGET_BASE` (`2`), `params.gadget_base > MAX_GADGET_BASE` (`1_048_576`), or `params.gadget_base >= params.ring.modulus()`.
//!   Decision: base range guard refuses degenerate `< 2`, `> 2^{20}`, or `>= p` gadget base so `b^{τ - 1} < p < b^τ` (`τ >= 2`) and `u128` smoothing-width checks stay well-defined.
//!   Dependency: `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Err(Mp12TrapdoorError::GadgetBaseOutOfBounds { min_base: MIN_GADGET_BASE, max_base: MAX_GADGET_BASE, modulus: params.ring.modulus(), actual_base: params.gadget_base })`.
//! - `BRANCH-GADGET-EXTENDED-COLUMNS-EXCEED-MAXIMUM`: Condition: `module_rank` and `gadget_base` are valid, and checked column total `extended_columns = 2 * ν + ν * τ + HINT_COLUMN_COUNT` exceeds `MAX_MODULE_DIMENSION` (`256`).
//!   Decision: module-width ceiling guard refuses `(ν, τ)` pairs whose extended parity matrix `A = [A_0 | A_1]` would exceed `MAX_MODULE_DIMENSION`.
//!   Dependency: `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Err(Mp12TrapdoorError::ExtendedColumnsExceedMaximum { max_columns: MAX_MODULE_DIMENSION, actual_columns: extended_columns })`.
//! - `BRANCH-GADGET-VALID`: Condition: `params.module_rank` lies within `1..=63`, `params.gadget_base` lies within `2..=min(MAX_GADGET_BASE, p - 1)`, and `2 * ν + ν * τ + 2 <= MAX_MODULE_DIMENSION`.
//!   Decision: computes `gadget_powers = [1, b, ..., b^{τ - 1}]` via checked `u128` power progression (`b^{τ - 1} < p < b^τ`) and records `(semi_random_columns = 2 * ν, gadget_columns = ν * τ, base_columns = 2 * ν + ν * τ, extended_columns = base_columns + 2)`.
//!   Dependency: `PrimeRingDescriptor::modulus`, `PrimeRingDescriptor::degree`.
//!   Outcome: returns `Ok(Mp12GadgetDescriptor)`.
//!
//! Branches (`SpectralRatioBound::try_new`):
//! - `BRANCH-SPECTRAL-RATIO-DENOMINATOR-OUT-OF-BOUNDS`: Condition: `params.denominator == 0` or `params.denominator > MAX_SPECTRAL_RATIO_DENOMINATOR` (`1_000_000`).
//!   Decision: denominator guard refuses zero or over-ceiling rational scale ahead of unity comparison.
//!   Dependency: none.
//!   Outcome: returns `Err(Mp12TrapdoorError::SpectralRatioDenominatorOutOfBounds { min_denominator: 1, max_denominator: MAX_SPECTRAL_RATIO_DENOMINATOR, actual_denominator: params.denominator })`.
//! - `BRANCH-SPECTRAL-RATIO-BELOW-UNITY`: Condition: `params.denominator` lies within `1..=MAX_SPECTRAL_RATIO_DENOMINATOR` and `params.numerator < params.denominator`.
//!   Decision: ratio guard refuses impossible `max_k g_d(ζ_k) / min_k g_d(ζ_k) < 1` threshold.
//!   Dependency: none.
//!   Outcome: returns `Err(Mp12TrapdoorError::SpectralRatioBelowUnity { numerator: params.numerator, denominator: params.denominator })`.
//! - `BRANCH-SPECTRAL-RATIO-VALID`: Condition: `params.denominator` lies within `1..=MAX_SPECTRAL_RATIO_DENOMINATOR` and `params.numerator >= params.denominator`.
//!   Decision: divides `params.numerator` and `params.denominator` by their greatest common divisor into canonical rational form.
//!   Dependency: none.
//!   Outcome: returns `Ok(SpectralRatioBound)`.
//!
//! Branches (`Mp12PublicParityMatrix::try_new`, `Mp12ErasedRzHintBundle::try_new`, and `Mp12PlantedBezoutHintBundle::try_new`):
//! - `BRANCH-PARITY-MATRIX-SHAPE-OR-RING-MISMATCH`: Condition: `Mp12PublicParityMatrix::try_new` receives `a_bar_prime_rows.len() != ν`, `a_gadget_rows.len() != ν`, any row in `a_bar_prime_rows` with length `!= ν`, any row in `a_gadget_rows` with length `!= w`, or any entry whose `*entry.ring() != *params.descriptor.ring()`.
//!   Decision: ascending row-and-column scan checks `a_bar_prime_rows` then `a_gadget_rows` and refuses mismatched row counts, column counts, or `PrimeRingDescriptor` values.
//!   Dependency: `RingPolynomial::ring`, `Mp12GadgetDescriptor::ring`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`MatrixRowCountMismatch`, `MatrixColumnCountMismatch`, or `LatticeRing(LatticeRingError::RingDescriptorMismatch { .. })`).
//! - `BRANCH-PARITY-MATRIX-VALID`: Condition: `a_bar_prime_rows` has shape `ν × ν`, `a_gadget_rows` has shape `ν × w`, and every `RingPolynomial` matches `params.descriptor.ring()`.
//!   Decision: admits `(descriptor, seed_a_bar, a_bar_prime_rows, a_gadget_rows)` representing `A_0 = [I_ν | A'_bar | A_{gad}]`.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Ok(Mp12PublicParityMatrix)`.
//! - `BRANCH-HINT-BUNDLE-SHAPE-OR-RING-MISMATCH`: Condition: `Mp12ErasedRzHintBundle::try_new` or `Mp12PlantedBezoutHintBundle::try_new` receives `a1_columns` whose `2` column vectors do not each carry `ν` `RingPolynomial`s over `descriptor.ring()`, `z_top` or `d_tilde` with length `!= μ_0`, or any signed polynomial (`z_top`, `m2`, `d_tilde`, `bezout_one_plus_fg`, `bezout_f`, or `gram_polynomial`) whose `degree() != descriptor.degree()`.
//!   Decision: ascending structural scan checks `a1_columns` row counts and ring descriptors followed by signed kernel-hint vector lengths and `CyclotomicDegree` equality.
//!   Dependency: `RingPolynomial::ring`, `SignedPolynomial::degree`, `Mp12GadgetDescriptor::ring`, `Mp12GadgetDescriptor::degree`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`MatrixRowCountMismatch`, `MatrixColumnCountMismatch`, or `LatticeRing(LatticeRingError::RingDescriptorMismatch { .. } | LatticeRingError::DegreeMismatch { .. })`).
//! - `BRANCH-HINT-BUNDLE-VALID`: Condition: all `a1_columns` and signed kernel-hint polynomials in `Mp12ErasedRzHintBundle::try_new` or `Mp12PlantedBezoutHintBundle::try_new` match `descriptor`'s dimensions, ring, and degree.
//!   Decision: admits the public `R_Z`-free or `z_{rand}`-free 2-column hint bundle.
//!   Dependency: `RingPolynomial::ring`, `SignedPolynomial::degree`.
//!   Outcome: returns `Ok(Mp12ErasedRzHintBundle)` or `Ok(Mp12PlantedBezoutHintBundle)`.
//!
//! Branches (`Mp12TrapdoorSecret::try_new`, `Mp12Perturbation::try_new`, zeroization, diagnostic redaction, and move-recovery errors):
//! - `BRANCH-TRAPDOOR-SECRET-SHAPE-OR-DEGREE-MISMATCH`: Condition: `Mp12TrapdoorSecret::try_new` receives `r0_rows.len() != 2 * ν`, any row with length `!= w`, or any `SignedPolynomial` with `degree() != params.descriptor.degree()`.
//!   Decision: checks row count, column counts, and polynomial degrees, scrubbing `params.r0_rows` via `zeroize::Zeroize` before returning.
//!   Dependency: `SignedPolynomial::degree`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.r0_rows` and returns `Err(Mp12TrapdoorError)` (`MatrixRowCountMismatch`, `MatrixColumnCountMismatch`, or `LatticeRing(LatticeRingError::DegreeMismatch { .. })`).
//! - `BRANCH-TRAPDOOR-SECRET-DIST-BOUND-EXCEEDS-MAXIMUM`: Condition: `r0_rows` has shape `(2ν) × w` over `descriptor.degree()`, and `params.distribution.coefficient_tail_bound() > MAX_TRAPDOOR_COEFF_ABS_BOUND` (`16_384`).
//!   Decision: distribution tail-bound ceiling guard refuses over-wide trapdoor distributions ahead of coefficient scanning and `Q30` spectral evaluation, scrubbing `params.r0_rows` via `zeroize::Zeroize` before returning.
//!   Dependency: `Mp12TrapdoorDistribution::coefficient_tail_bound`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.r0_rows` and returns `Err(Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum { max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND, actual_abs_bound: params.distribution.coefficient_tail_bound() })`.
//! - `BRANCH-TRAPDOOR-SECRET-COEFF-OUT-OF-BOUNDS`: Condition: `r0_rows` has shape `(2ν) × w` over `descriptor.degree()`, `params.distribution.coefficient_tail_bound() <= MAX_TRAPDOOR_COEFF_ABS_BOUND`, and at least one coefficient exceeds `params.distribution.coefficient_tail_bound()`.
//!   Decision: constant-time full-matrix scan records the lowest offending `(row_index, col_index, coeff_index)` via `subtle::ConditionallySelectable` without early secret-dependent exit, scrubs `params.r0_rows`, and omits secret values from the error.
//!   Dependency: `Mp12TrapdoorDistribution::coefficient_tail_bound`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.r0_rows` and returns `Err(Mp12TrapdoorError::TrapdoorCoefficientOutOfBounds { row_index, col_index, coeff_index, max_abs_bound })`.
//! - `BRANCH-TRAPDOOR-SECRET-VALID`: Condition: `r0_rows` has shape `(2ν) × w` over `descriptor.degree()`, `params.distribution.coefficient_tail_bound() <= MAX_TRAPDOOR_COEFF_ABS_BOUND`, and every coefficient satisfies `|c| <= params.distribution.coefficient_tail_bound()`.
//!   Decision: computes the `Q30` canonical-embedding slot-wise Hermitian spectral norm bound `max_slot_s1_squared_q30` across all `d / 2` cyclotomic root pairs, scrubs temporary evaluation buffers, and moves `r0_rows` into zeroize-on-drop `Mp12TrapdoorSecret` custody.
//!   Dependency: `Mp12TrapdoorDistribution::coefficient_tail_bound`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(Mp12TrapdoorSecret)`.
//! - `BRANCH-PERTURBATION-SHAPE-RING-OR-WIDTH-INVALID`: Condition: `Mp12Perturbation::try_new` receives `gadget_width` failing `σ_G^2 >= b^2 + 1`, `target_width` failing `s^2 > σ_G^2 + r^2`, `p1.len() != 2 * ν`, `p2.len() != w`, `w_bar.len() != ν`, `w_gadget.len() != ν`, or any polynomial failing `descriptor` degree/ring alignment.
//!   Decision: validates width inequalities, vector lengths, degrees, and rings, scrubbing `p1`, `p2`, `w_bar`, and `w_gadget` in place prior to returning.
//!   Dependency: `SignedPolynomial::degree`, `RingPolynomial::ring`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params` buffers and returns `Err(Mp12TrapdoorError)` (`GadgetWidthBelowSmoothingBound`, `TargetWidthBelowSmoothingBound`, `MatrixRowCountMismatch`, or `LatticeRing(LatticeRingError)`).
//! - `BRANCH-PERTURBATION-VALID`: Condition: `gadget_width`, `target_width`, `p1`, `p2`, `w_bar`, and `w_gadget` satisfy all width, dimension, degree, and ring invariants.
//!   Decision: moves `p1`, `p2`, `w_bar`, and `w_gadget` into move-only (`!Clone`, `!Copy`) zeroize-on-drop `Mp12Perturbation` custody without copying.
//!   Dependency: none.
//!   Outcome: returns `Ok(Mp12Perturbation)`.
//! - `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2`: Condition: `Mp12TrapdoorSecret` or `Mp12Perturbation` is formatted via `Debug`/`Display`, drops (or transient `R_Z` / `z_{rand}` buffers scrub and drop inside or outside a `#[cfg(test)]` guard-armed zeroization assertion scope), or is compared under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Debug`/`Display` render non-secret `Mp12GadgetDescriptor`, distribution kind, or width metadata alone, `Drop` scrubs all private polynomial and spectral buffers via `zeroize::Zeroize` while `#[cfg(test)]` `observe_*` hooks check their per-observer thread-local `std::cell::Cell<bool>` arm flag (`false` by default, set `true` by an arming function returning a `Drop` guard that disarms the flag and empties the bounded per-thread store on scope exit or unwind) and return immediately without recording when disarmed, and test-only `ct_eq`/`eq` compare metadata and polynomial coefficients in constant time without early secret-dependent branching.
//!   Dependency: `zeroize::Zeroize::zeroize`, `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: writes secret-free diagnostics, zeroes released memory on drop (recording bounded post-scrub summaries during guard-armed `#[cfg(test)]` scopes, clearing and disarming on guard drop, and retaining zero snapshots when disarmed), or returns constant-time equality result.
//! - `BRANCH-ERRORS-AND-SINGLE-USE-RECOVERY`: Condition: `Mp12TrapdoorError`, `Mp12SingleUseCoinError`, or `Mp12OnlineSampleError` is formatted via `Debug`/`Display`, inspected via `std::error::Error::source`, or consumed via `into_unconsumed_coin` / `into_unconsumed` (or compared under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: `Mp12TrapdoorError` formats non-secret bounds/indices and delegates `source` on `LatticeRing`, `DiscreteGaussian`, `SecretWrapper`, and `SingleUseWrapper` (`None` on local variants); `Mp12SingleUseCoinError` and `Mp12OnlineSampleError` render metadata-only `Debug`/`Display`, expose `Some(&self.reason)` from `source`, and return unconsumed `SingleUseWrapper` or `RecoveredOnlineSampleInputs { perturbation, online_coin }` intact by move.
//!   Dependency: `SingleUseWrapper::fmt`, `Mp12Perturbation::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostics, surfaces the underlying typed error reference, or recovers unconsumed single-use inputs by move.
//!
//! Branches (`Mp12TrapdoorEngine::new` and `expand_a_bar_prime`):
//! - `BRANCH-ENGINE-NEW`: Condition: caller supplies `Mp12TrapdoorEngineConstructorParams { ring_capability, gaussian_capability }`.
//!   Decision: constructs deterministic `IMp12TrapdoorCapability` implementation over the injected `ILatticeRingCapability` and `IDiscreteGaussianCapability` collaborators.
//!   Dependency: none.
//!   Outcome: returns `Mp12TrapdoorEngine<R, G>`.
//! - `BRANCH-EXPAND-ABAR-CONTEXT-EXCEEDS-MAXIMUM`: Condition: `payload.transcript_context.len() > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH` (`65_536`).
//!   Decision: transcript-context ceiling guard refuses oversized public context ahead of `SHAKE256` initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(Mp12TrapdoorError::TranscriptContextExceedsMaximum { max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, actual_byte_length: payload.transcript_context.len() })`.
//! - `BRANCH-EXPAND-ABAR-SUCCESS`: Condition: `payload.transcript_context.len() <= MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH`.
//!   Decision: absorbs `"CT-MP12-ABAR-V1"`, canonical `params.descriptor` dimensions (`degree`, `modulus`, `module_rank`, `gadget_base`), length-framed `payload.transcript_context`, and `payload.seed_a_bar` into `tiny_keccak::Shake::v256`, draws unbiased `< p` residues via `(1_u64 << modulus_bits) - 1` bitmask rejection across `ν × ν` polynomials, scrubs squeeze buffers, and constructs `RingPolynomial` rows.
//!   Dependency: `tiny_keccak::Shake::v256`, `PrimeRingDescriptor::modulus_bits`, `RingPolynomial::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExpandABarPrimeSuccessReturn { a_bar_prime_rows })`.
//!
//! Branches (`Mp12TrapdoorEngine::gen_trap`):
//! - `BRANCH-GENTRAP-INPUT-BOUNDS-REFUSAL`: Condition: `params.distribution.coefficient_tail_bound() > MAX_TRAPDOOR_COEFF_ABS_BOUND` (`16_384`), `payload.seed.form_descriptor().declared_byte_length()` falls outside `MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH` (`32..=1024`), `payload.domain_tag` is empty or exceeds `MAX_DOMAIN_TAG_BYTE_LENGTH` (`256`), or `payload.transcript_context` exceeds `MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH` (`65_536`).
//!   Decision: checks `params.distribution.coefficient_tail_bound() <= MAX_TRAPDOOR_COEFF_ABS_BOUND` first, followed by seed byte length, non-empty/bounded `domain_tag`, and bounded `transcript_context` in order, refusing invalid distribution or framing inputs without exposing secret seed bytes.
//!   Dependency: `Mp12TrapdoorDistribution::coefficient_tail_bound`, `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`TrapdoorDistributionBoundExceedsMaximum`, `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-GENTRAP-COLLABORATOR-FAILURE`: Condition: distribution and framing inputs are valid, and an inner `IDiscreteGaussianCapability` or `ILatticeRingCapability` call returns `Err`.
//!   Decision: scrubs any partially sampled `R_0` rows and XOF/NTT buffers via `zeroize::Zeroize` and surfaces the collaborator error unchanged.
//!   Dependency: `IDiscreteGaussianCapability`, `ILatticeRingCapability`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12TrapdoorError::DiscreteGaussian(err))` or `Err(Mp12TrapdoorError::LatticeRing(err))`.
//! - `BRANCH-GENTRAP-SUCCESS`: Condition: distribution and framing inputs are valid and all collaborator ring and sampler operations succeed.
//!   Decision: derives `32`-byte `seed_a_bar` from a domain-separated `"CT-MP12-GENTRAP-ABAR-V1"` `SHAKE256` stream over `payload.seed.expose_secret_bytes()`, expands `A'_bar ∈ R_p^{ν × ν}` via `expand_a_bar_prime` over `(seed_a_bar, payload.transcript_context)`, samples `R_0 ∈ R^{(2ν) × w}` row by row (`w <= MAX_MODULE_DIMENSION`) according to `params.distribution` via `IDiscreteGaussianCapability`, computes `A_{gad} = (G - [I_ν | A'_bar] * R_0) mod p ∈ R_p^{ν × w}` in the NTT domain via `ILatticeRingCapability`, scrubs intermediate buffers, and constructs `(Mp12PublicParityMatrix, Mp12TrapdoorSecret)`.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `Mp12TrapdoorEngine::expand_a_bar_prime`, `IDiscreteGaussianCapability`, `ILatticeRingCapability`, `Mp12PublicParityMatrix::try_new`, `Mp12TrapdoorSecret::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(GenTrapSuccessReturn { parity_matrix, trapdoor })` satisfying `A_0 * [R_0; I_w] ≡ G (mod p)`.
//!
//! Branches (`Mp12TrapdoorEngine::generate_erased_rz_hint_columns` and `plant_bezout_hint_columns`):
//! - `BRANCH-ERASED-RZ-DEGREE-OR-BOUNDS-REFUSAL`: Condition: `params.rz_distribution.coefficient_tail_bound() > MAX_TRAPDOOR_COEFF_ABS_BOUND` (`16_384`), `payload.m2.degree() != payload.parity_matrix.descriptor().degree()`, `payload.rz_seed` declared byte length falls outside `32..=1024`, `payload.domain_tag` is empty or `> 256` bytes, or `payload.transcript_context` exceeds `65_536` bytes.
//!   Decision: checks `params.rz_distribution.coefficient_tail_bound() <= MAX_TRAPDOOR_COEFF_ABS_BOUND` first, followed by `m2` degree alignment and seed, `domain_tag`, and `transcript_context` byte bounds before sampling `R_Z`.
//!   Dependency: `Mp12TrapdoorDistribution::coefficient_tail_bound`, `SignedPolynomial::degree`, `SecretWrapper::form_descriptor`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`TrapdoorDistributionBoundExceedsMaximum`, `LatticeRing(LatticeRingError::DegreeMismatch { .. })`, `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-ERASED-RZ-COLLABORATOR-FAILURE`: Condition: distribution, degree, and framing bounds hold, and `IDiscreteGaussianCapability` or `ILatticeRingCapability` returns `Err` while forming `R_Z`, `A_1`, or `z_top`.
//!   Decision: scrubs all transient `R_Z` polynomials and NTT buffers in place via `zeroize::Zeroize` and surfaces the collaborator error unchanged.
//!   Dependency: `IDiscreteGaussianCapability`, `ILatticeRingCapability`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `R_Z` and returns `Err(Mp12TrapdoorError::DiscreteGaussian(err))` or `Err(Mp12TrapdoorError::LatticeRing(err))`.
//! - `BRANCH-ERASED-RZ-SUCCESS`: Condition: distribution, degree, and framing bounds hold and all ring and sampler steps succeed.
//!   Decision: samples transient `R_Z ∈ R^{μ_0 × 2}` from `payload.rz_seed` under `params.rz_distribution`, computes `A_1 = -A_0 * R_Z mod p ∈ R_p^{ν × 2}` and exact integer `z_top = R_Z * [2; m_2] ∈ R^{μ_0}` (`A * (z_top, 2, m_2) ≡ 0 mod p`), and scrubs and drops `R_Z` plus all transient buffers prior to returning (`CR-07`).
//!   Dependency: `IDiscreteGaussianCapability`, `ILatticeRingCapability`, `Mp12ErasedRzHintBundle::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `R_Z` completely and returns `Ok(GenerateErasedRzHintColumnsSuccessReturn { hint_bundle })`.
//! - `BRANCH-PLANT-BEZOUT-PARAM-OR-BOUNDS-REFUSAL`: Condition: `params.d_tilde_ternary_weight` or `params.fg_ternary_weight` falls outside `1..=degree`, `params.max_trials` falls outside `1..=MAX_BEZOUT_SPECTRAL_TRIALS` (`256`), or `payload.seed` / `domain_tag` / `transcript_context` fails length bounds.
//!   Decision: validates non-zero bounded ternary weights, trial budget, and framing byte bounds ahead of sponge initialization.
//!   Dependency: `CyclotomicDegree::degree`, `SecretWrapper::form_descriptor`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`BezoutWeightOutOfBounds`, `BezoutTrialBudgetOutOfBounds`, `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-PLANT-BEZOUT-SPECTRAL-BUDGET-EXHAUSTED`: Condition: parameters and framing bounds hold, and across every deterministic counter in `0..params.max_trials` the candidate `g_d = ∑_j σ_{-1}(d_j) * d_j` has `min_k g_d(ζ_k) <= 0` or exceeds `params.spectral_ratio_bound` under `Q30` fixed-point cyclotomic evaluation.
//!   Decision: scrubs every rejected `(d̃, f, g, g_d)` candidate in place via `zeroize::Zeroize` and fails closed when `params.max_trials` exhausts.
//!   Dependency: `IDiscreteGaussianCapability`, `ILatticeRingCapability`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12TrapdoorError::SpectralFlatnessTrialBudgetExhausted { trials_attempted: params.max_trials })`.
//! - `BRANCH-PLANT-BEZOUT-COLLABORATOR-FAILURE`: Condition: parameters and framing bounds hold, and an inner `IDiscreteGaussianCapability` or `ILatticeRingCapability` call returns `Err`.
//!   Decision: scrubs transient `(d̃, f, g, z_{rand})` buffers via `zeroize::Zeroize` and carries the collaborator error intact.
//!   Dependency: `IDiscreteGaussianCapability`, `ILatticeRingCapability`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12TrapdoorError::DiscreteGaussian(err))` or `Err(Mp12TrapdoorError::LatticeRing(err))`.
//! - `BRANCH-PLANT-BEZOUT-SUCCESS`: Condition: parameters and framing bounds hold and a deterministic trial within `0..params.max_trials` yields `min_k g_d(ζ_k) > 0` satisfying any `params.spectral_ratio_bound`.
//!   Decision: forms `d = (d̃, 1 + f * g, f) ∈ R^{μ_0 + 2}`, samples uniform blinding `z_{rand} ← U(R_p^ν)` from a domain-separated `"CT-MP12-BEZOUT-ZRAND-V1"` `SHAKE256` stream over `payload.seed.expose_secret_bytes()`, sets `a_{μ_0 + 1} = (-A_0 * d̃ + f * z_{rand}) mod p` and `a_{μ_0 + 2} = (g * A_0 * d̃ - (1 + f * g) * z_{rand}) mod p` (`A * d ≡ 0 mod p`), and scrubs `z_{rand}`, `g`, and all temporary buffers in place before returning (`CR-07`).
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `IDiscreteGaussianCapability`, `ILatticeRingCapability`, `Mp12PlantedBezoutHintBundle::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `z_{rand}` and `g` and returns `Ok(PlantBezoutHintColumnsSuccessReturn { hint_bundle, trials_used })`.
//!
//! Branches (`Mp12TrapdoorEngine::verify_trapdoor_relation` and `verify_hint_kernel_relation`):
//! - `BRANCH-VERIFY-TRAPDOOR-MISMATCH`: Condition: `*payload.parity_matrix.descriptor() != *payload.trapdoor.descriptor()`, `payload.parity_matrix.seed_a_bar() != payload.trapdoor.seed_a_bar()`, `payload.transcript_context.len() > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH` (`65_536`), `payload.parity_matrix.a_bar_prime_rows()` disagrees with `expand_a_bar_prime` over `(payload.parity_matrix.seed_a_bar(), payload.transcript_context)`, or `(A_0 * [R_0; I_w])[row_index][col_index] != G[row_index][col_index]` at the lowest offending `(row_index, col_index)`.
//!   Decision: checks descriptor equality, `seed_a_bar` equality, `payload.transcript_context` byte-length ceiling, deterministic `A'_bar` expansion via `expand_a_bar_prime` over `(payload.parity_matrix.seed_a_bar(), payload.transcript_context)`, and NTT-accelerated `A_0 * [R_0; I_w] mod p` equality against `G = I_ν ⊗ [1, b, ..., b^{τ - 1}]` in ascending `(row_index, col_index)` order.
//!   Dependency: `Mp12TrapdoorEngine::expand_a_bar_prime`, `ILatticeRingCapability`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`GadgetDescriptorMismatch`, `SeedABarMismatch`, `TranscriptContextExceedsMaximum`, `TrapdoorRelationInvalid { row_index, col_index }`, or `LatticeRing`).
//! - `BRANCH-VERIFY-TRAPDOOR-VALID`: Condition: descriptors and `seed_a_bar` match, `payload.transcript_context.len() <= MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH`, deterministic `A'_bar` matches `expand_a_bar_prime` over `(payload.parity_matrix.seed_a_bar(), payload.transcript_context)`, and all `ν × w` entries of `A_0 * [R_0; I_w] ≡ G (mod p)` match.
//!   Decision: confirms `[MP12]` `G`-trapdoor relation across all `w` gadget columns.
//!   Dependency: `Mp12TrapdoorEngine::expand_a_bar_prime`, `ILatticeRingCapability`.
//!   Outcome: returns `Ok(VerifyTrapdoorRelationSuccessReturn { verified_columns: w })`.
//! - `BRANCH-VERIFY-HINT-MISMATCH`: Condition: `payload.hint_bundle`'s descriptor differs from `payload.parity_matrix.descriptor()`, or at the lowest offending `row_index` in `0..ν` `(A_0 * z_top + A_1 * [2; m_2])[row_index] != 0` (for `Mp12HintBundleRef::ErasedRz`) or `(A_0 * d̃ + a_{μ_0 + 1} * (1 + f * g) + a_{μ_0 + 2} * f)[row_index] != 0` (for `Mp12HintBundleRef::PlantedBezout`).
//!   Decision: checks descriptor alignment and evaluates the exact homogeneous kernel identity modulo `p` across `row_index ∈ 0..ν`.
//!   Dependency: `ILatticeRingCapability`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`GadgetDescriptorMismatch`, `HintKernelRelationInvalid { row_index }`, or `LatticeRing`).
//! - `BRANCH-VERIFY-HINT-VALID`: Condition: descriptors match and all `ν` rows of `A * z_pub ≡ 0 (mod p)` or `A * d ≡ 0 (mod p)` evaluate to zero in `R_p`.
//!   Decision: confirms homogeneous kernel membership of the public 2-column hint vector.
//!   Dependency: `ILatticeRingCapability`.
//!   Outcome: returns `Ok(VerifyHintKernelRelationSuccessReturn { verified_rows: ν })`.
//!
//! Branches (`Mp12TrapdoorEngine::sample_g`):
//! - `BRANCH-SAMPLE-G-WIDTH-BELOW-SMOOTHING-BOUND`: Condition: `u128::from(params.gadget_width.numerator())^2 < (u128::from(b)^2 + 1) * u128::from(params.gadget_width.denominator())^2`.
//!   Decision: exact `u128` cross-multiplication guard refuses sub-smoothing gadget width `< √(b^2 + 1)` ahead of syndrome and seed inspection.
//!   Dependency: `GaussianWidth::numerator`, `GaussianWidth::denominator`, `Mp12GadgetDescriptor::gadget_base`.
//!   Outcome: returns `Err(Mp12TrapdoorError::GadgetWidthBelowSmoothingBound { gadget_base: b, width_numerator: params.gadget_width.numerator(), width_denominator: params.gadget_width.denominator() })`.
//! - `BRANCH-SAMPLE-G-SYNDROME-OR-BOUNDS-REFUSAL`: Condition: `params.gadget_width` satisfies `σ_G^2 >= b^2 + 1`, and `payload.syndrome.len() != ν`, any `*payload.syndrome[row].ring() != *params.descriptor.ring()`, or `payload.seed` / `domain_tag` / `transcript_context` fails length bounds.
//!   Decision: validates syndrome arity, per-row `PrimeRingDescriptor` alignment, and seed/tag/context byte bounds before sponge initialization.
//!   Dependency: `RingPolynomial::ring`, `SecretWrapper::form_descriptor`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`SyndromeLengthMismatch`, `LatticeRing(LatticeRingError::RingDescriptorMismatch { .. })`, `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-SAMPLE-G-COLLABORATOR-FAILURE`: Condition: width, syndrome, and framing inputs are valid, and `IDiscreteGaussianCapability::sample_coset_scalars` or `SignedPolynomial::try_new` returns `Err`.
//!   Decision: scrubs working base-`b` digit and nearest-plane residual buffers via `zeroize::Zeroize` and carries the collaborator error unchanged.
//!   Dependency: `IDiscreteGaussianCapability::sample_coset_scalars`, `SignedPolynomial::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12TrapdoorError::DiscreteGaussian(err))` or `Err(Mp12TrapdoorError::LatticeRing(err))`.
//! - `BRANCH-SAMPLE-G-SUCCESS`: Condition: width, syndrome, and framing inputs are valid and all scalar coset draws succeed.
//!   Decision: decomposes each residue of `payload.syndrome` in base `b` into `t ∈ {0, ..., b - 1}^τ`, runs `τ`-step backward nearest-plane over `S_τ` from `j = τ - 1` (`center = -u / p`) down to `j = 0` (`center = (b^{j + 1} h_j - D_j c_{j + 1}) / D_{j + 1}` in checked `256`-bit integer arithmetic, right-shifted only when `D_{j + 1} > MAX_COSET_CENTER_DENOMINATOR`) with pure-integer `u128::isqrt` rational step widths `σ_j = σ_G / ‖s̃_j‖_2` via `IDiscreteGaussianCapability::sample_coset_scalars`, assembles `z = t + S_τ * x`, scrubs all working buffers, and constructs `w = ν * τ` `SignedPolynomial`s.
//!   Dependency: `IDiscreteGaussianCapability::sample_coset_scalars`, `GaussianWidth::try_new`, `RationalCosetCenter::try_new`, `SignedPolynomial::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SampleGSuccessReturn { gadget_preimage })` satisfying `G * gadget_preimage ≡ syndrome (mod p)`.
//!
//! Branches (`Mp12TrapdoorEngine::sample_perturbation` and `complete_sample_d`):
//! - `BRANCH-PERTURBATION-COIN-OR-INPUT-REFUSAL-RECOVERED`: Condition: `payload.perturbation_coin.form_descriptor().payload_kind() != SingleUsePayloadKind::Secret`, `payload.perturbation_coin.form_descriptor().declared_byte_length()` falls outside `32..=1024`, `domain_tag` / `transcript_context` fails length bounds, `*payload.parity_matrix.descriptor() != *payload.trapdoor.descriptor()`, `payload.parity_matrix.seed_a_bar() != payload.trapdoor.seed_a_bar()`, `params.gadget_width` fails `σ_G^2 >= b^2 + 1`, or `params.target_width` fails `s^2 > σ_G^2 + r^2` (`r = 4`) or fails positive-definite `Q30` slot-wise `(2ν) × (2ν)` Hermitian Schur-complement Cholesky `Σ'_{1|2}(ζ_k) > 0` at some `(slot_index, pivot_row)` (or a collaborator call fails prior to commit).
//!   Decision: validates all coin, framing, descriptor, `seed_a_bar`, and slot-wise Cholesky preconditions prior to committing `payload.perturbation_coin`, scrubs temporary Cholesky buffers, and preserves `payload.perturbation_coin` unconsumed inside `Mp12SingleUseCoinError`.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::payload_kind`, `SingleUseFormDescriptor::declared_byte_length`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12SingleUseCoinError)` carrying `reason: Mp12TrapdoorError` and unconsumed `payload.perturbation_coin` recoverable via `Mp12SingleUseCoinError::into_unconsumed_coin`.
//! - `BRANCH-PERTURBATION-SUCCESS-COMMITTED`: Condition: coin, framing, descriptor, `seed_a_bar`, and slot-wise Hermitian Schur-complement Cholesky checks all succeed.
//!   Decision: borrows `payload.perturbation_coin.expose_secret_bytes()`, samples `2^{30}`-width fine-grid Gaussians via `IDiscreteGaussianCapability::sample_gaussian_vector`, applies `(-σ_G^2 / (s'^2 - σ_G^2)) R_0 * y_2 + L_1 * η_1` in the `Q30` cyclotomic evaluation domain, rounds `(y_1, y_2)` independently at width `r = 4` via `IDiscreteGaussianCapability::sample_coset_polynomial` into `(p_1, p_2) ∈ R^{2ν} × R^w`, computes `w_bar = A_bar * (p_1 - R_0 * p_2) mod p` and `w_gadget = G * p_2 mod p`, commits `payload.perturbation_coin` via `SingleUseWrapper::commit` (`SingleUseCommitMode::OutputEmission`), and scrubs intermediate buffers.
//!   Dependency: `SingleUseWrapper::expose_secret_bytes`, `SingleUseWrapper::commit`, `IDiscreteGaussianCapability`, `ILatticeRingCapability`, `Mp12Perturbation::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: commits and scrubs `payload.perturbation_coin` and returns `Ok(SamplePerturbationSuccessReturn { perturbation, commit_receipt })`.
//! - `BRANCH-ONLINE-SAMPLE-D-REFUSAL-RECOVERED@v2`: Condition: `payload.online_coin.form_descriptor().payload_kind() != SingleUsePayloadKind::Secret`, `payload.online_coin.form_descriptor().declared_byte_length()` falls outside `32..=1024`, `domain_tag` / `transcript_context` fails length bounds, `*payload.trapdoor.descriptor() != *payload.perturbation.descriptor()`, `payload.syndrome.len() != ν`, or any `*payload.syndrome[row].ring() != *payload.trapdoor.descriptor().ring()` (or an inner `sample_g` or `ILatticeRingCapability::signed_negacyclic_inner_product` / ring call fails prior to commit).
//!   Decision: validates all online preconditions before consuming `payload.perturbation` or committing `payload.online_coin`, preserving both move-only inputs intact inside `Mp12OnlineSampleError`.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `RingPolynomial::ring`, `ILatticeRingCapability::signed_negacyclic_inner_product`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12OnlineSampleError)` carrying `reason: Mp12TrapdoorError` and `RecoveredOnlineSampleInputs { perturbation, online_coin }` recoverable via `Mp12OnlineSampleError::into_unconsumed`.
//! - `BRANCH-ONLINE-SAMPLE-D-SUCCESS-COMMITTED@v2`: Condition: online coin, framing, descriptor, and syndrome checks succeed.
//!   Decision: computes adjusted gadget syndrome `v = (syndrome - (w_bar + w_gadget)) mod p ∈ R_p^ν`, runs `sample_g` over `v` at `perturbation.gadget_width()` using a temporary zeroizing `SecretWrapper` derived from `payload.online_coin.expose_secret_bytes()`, evaluates each of the `2ν` rows of `R_0 * z` in `Z[X]/(X^d + 1)` via one `ILatticeRingCapability::signed_negacyclic_inner_product` call over `(r0_row, z)` (`z` transformed once per column per row) to form `preimage = [p_1 + R_0 * z; p_2 + z] ∈ R^{μ_0}` (`A_0 * preimage ≡ syndrome mod p`), commits `payload.online_coin` via `SingleUseCommitMode::OutputEmission`, and drops and zeroizes `payload.perturbation` and `z`.
//!   Dependency: `SingleUseWrapper::expose_secret_bytes`, `SingleUseWrapper::commit`, `Mp12TrapdoorEngine::sample_g`, `ILatticeRingCapability::signed_negacyclic_inner_product`, `ILatticeRingCapability::signed_add`, `ILatticeRingCapability`, `Mp12Perturbation::drop`, `zeroize::Zeroize::zeroize`.
//!   Outcome: consumes and scrubs `payload.perturbation` and `payload.online_coin` and returns `Ok(CompleteSampleDSuccessReturn { preimage, commit_receipt })`.
//!
//! Branches (`Mp12TrapdoorEngine::sample_d` and `sample_d_extended`):
//! - `BRANCH-SAMPLE-D-REFUSAL-RECOVERED`: Condition: on `sample_d` or `sample_d_extended`, `payload.sampling_coin` is not `SingleUsePayloadKind::Secret` of length `32..=1024`, `domain_tag` / `transcript_context` fails bounds, `parity_matrix` and `trapdoor` disagree on descriptor or `seed_a_bar`, `syndrome` fails `ν` length or ring checks, `a1_columns` (on `sample_d_extended`) fails `2 × ν` shape or ring checks, or `gadget_width` / `target_width` fails smoothing or slot-wise Cholesky positive-definiteness.
//!   Decision: validates all structural and spectral preconditions before committing `payload.sampling_coin`, scrubs working state, and returns `payload.sampling_coin` unconsumed inside `Mp12SingleUseCoinError`.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `RingPolynomial::ring`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12SingleUseCoinError)` carrying `reason: Mp12TrapdoorError` and unconsumed `payload.sampling_coin` by move.
//! - `BRANCH-SAMPLE-D-SUCCESS-COMMITTED@v2`: Condition: all preconditions on `sample_d` hold.
//!   Decision: derives domain-separated offline perturbation and online `SampleG` `SHAKE256` sub-seeds from `payload.sampling_coin.expose_secret_bytes()`, evaluates each of the `2ν` rows of `R_0 * z` via one `ILatticeRingCapability::signed_negacyclic_inner_product` call inside online preimage assembly to compute `preimage = [p_1 + R_0 * z; p_2 + z] ∈ R^{μ_0}` satisfying `A_0 * preimage ≡ syndrome (mod p)` at spherical width `params.target_width`, commits `payload.sampling_coin` via `SingleUseCommitMode::OutputEmission`, and scrubs all transient buffers.
//!   Dependency: `SingleUseWrapper::expose_secret_bytes`, `SingleUseWrapper::commit`, `Mp12TrapdoorEngine::sample_perturbation`, `Mp12TrapdoorEngine::complete_sample_d`, `ILatticeRingCapability::signed_negacyclic_inner_product`, `zeroize::Zeroize::zeroize`.
//!   Outcome: commits and scrubs `payload.sampling_coin` and returns `Ok(SampleDSuccessReturn { preimage, commit_receipt })`.
//! - `BRANCH-SAMPLE-D-EXTENDED-SUCCESS-COMMITTED`: Condition: all preconditions on `sample_d_extended` hold over `A = [A_0 | A_1] ∈ R_p^{ν × (μ_0 + 2)}`.
//!   Decision: samples `(p_{h, 0}, p_{h, 1}) ← D_{R^2, params.target_width, 0}` via `IDiscreteGaussianCapability::sample_gaussian_vector` from a domain-separated `"CT-MP12-SAMPLED-EXT-HINT-V1"` sub-seed over `payload.sampling_coin.expose_secret_bytes()`, reduces syndrome to `u' = (syndrome - A_1 * [p_{h, 0}; p_{h, 1}]) mod p`, computes `a ∈ R^{μ_0}` via `sample_d` on `u'` (realizing implicit zero-row extension `R_ext = [R_0; 0_{2 × w}]` with unchanged `s_1`), commits `payload.sampling_coin` via `SingleUseCommitMode::OutputEmission`, and scrubs working buffers.
//!   Dependency: `SingleUseWrapper::expose_secret_bytes`, `SingleUseWrapper::commit`, `IDiscreteGaussianCapability::sample_gaussian_vector`, `ILatticeRingCapability`, `Mp12TrapdoorEngine::sample_d`, `zeroize::Zeroize::zeroize`.
//!   Outcome: commits and scrubs `payload.sampling_coin` and returns `Ok(SampleDExtendedSuccessReturn { extended_preimage, commit_receipt })` (`extended_preimage = (a, p_{h, 0}, p_{h, 1}) ∈ R^{μ_0 + 2}` satisfying `A * extended_preimage ≡ syndrome mod p`).
//!
//! Branches (`Mp12TrapdoorEngine::pack_trapdoor_secret`, `unpack_trapdoor_secret`, `pack_single_use_trapdoor_secret`, and `inspect_single_use_trapdoor_secret`):
//! - `BRANCH-PACK-TRAPDOOR-SECRET-COLLABORATOR-FAILURE`: Condition: on `pack_trapdoor_secret` or `pack_single_use_trapdoor_secret`, an inner per-row `ILatticeRingCapability::pack_secret_polynomials`, `SecretWrapper::try_new`, or `SingleUseWrapper::try_new` call returns `Err`.
//!   Decision: scrubs partially serialized header and row buffers via `zeroize::Zeroize` and surfaces the collaborator error unchanged.
//!   Dependency: `ILatticeRingCapability::pack_secret_polynomials`, `SecretWrapper::try_new`, `SingleUseWrapper::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12TrapdoorError::LatticeRing(err))`, `Err(Mp12TrapdoorError::SecretWrapper(err))`, or `Err(Mp12TrapdoorError::SingleUseWrapper(err))`.
//! - `BRANCH-PACK-TRAPDOOR-SECRET-SUCCESS`: Condition: caller supplies validated `payload.trapdoor` (`T_0`), and all `2ν` per-row `ILatticeRingCapability::pack_secret_polynomials` calls plus `SecretWrapper::try_new` succeed.
//!   Decision: serializes `PACKED_TRAPDOOR_MAGIC` header (`degree`, `modulus`, `module_rank`, `gadget_base`, `distribution` tag and canonical width `(numerator, denominator)`, `seed_a_bar`) concatenated across `0..2ν` with per-row constant-time `ILatticeRingCapability::pack_secret_polynomials` byte slices of `R_0` (`2ν` rows of `w = ν * τ <= MAX_MODULE_DIMENSION` polynomials each bounded by `distribution.coefficient_tail_bound()`, carrying zero `R_Z` or `z_{rand}` material), scrubs temporary row buffers via `zeroize::Zeroize`, and wraps into `SecretWrapper::try_new` under `SecretFormDescriptor::IssuanceSecret`.
//!   Dependency: `ILatticeRingCapability::pack_secret_polynomials`, `SecretWrapper::try_new`, `SecretWrapper::expose_secret_bytes`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(PackTrapdoorSecretSuccessReturn { secret_wrapper })`.
//! - `BRANCH-UNPACK-TRAPDOOR-SECRET-HEADER-OR-FORM-REFUSAL`: Condition: `payload.secret_wrapper.form_descriptor().material_kind() != SecretMaterialKind::IssuanceSecret`, `PACKED_TRAPDOOR_MAGIC` or header fields are malformed, header `Mp12GadgetDescriptor` disagrees with `params.expected_descriptor`, header distribution `coefficient_tail_bound() > MAX_TRAPDOOR_COEFF_ABS_BOUND` (`16_384`), declared byte length mismatches the header plus `2ν` packed `w`-polynomial row slices, or a per-row `SecretWrapper::try_new` or constant-time `ILatticeRingCapability::unpack_secret_polynomials` call fails.
//!   Decision: checks `SecretMaterialKind::IssuanceSecret`, fixed header framing, `Mp12GadgetDescriptor` equality against `params.expected_descriptor`, header distribution `coefficient_tail_bound() <= MAX_TRAPDOOR_COEFF_ABS_BOUND`, exact `2ν × w`-polynomial byte length, and per-row unpacking through temporary zeroizing `IssuanceSecret` `SecretWrapper`s (`SecretWrapper::try_new`), scrubbing temporary row buffers and unpacked polynomials via `zeroize::Zeroize` before returning.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretWrapper::expose_secret_bytes`, `SecretWrapper::try_new`, `Mp12TrapdoorDistribution::coefficient_tail_bound`, `ILatticeRingCapability::unpack_secret_polynomials`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`PackedTrapdoorHeaderInvalid`, `GadgetDescriptorMismatch`, `TrapdoorDistributionBoundExceedsMaximum`, `SecretWrapper`, or `LatticeRing`) without leaking secret bytes.
//! - `BRANCH-UNPACK-TRAPDOOR-SECRET-SUCCESS`: Condition: `payload.secret_wrapper` carries `SecretMaterialKind::IssuanceSecret`, header matches `params.expected_descriptor` with distribution `coefficient_tail_bound() <= MAX_TRAPDOOR_COEFF_ABS_BOUND` and exact `2ν × w`-polynomial byte length, and all `2ν` per-row `SecretWrapper::try_new` and constant-time `ILatticeRingCapability::unpack_secret_polynomials` calls succeed.
//!   Decision: borrows `payload.secret_wrapper.expose_secret_bytes()` in place, wraps each of the `2ν` packed row slices (`w = ν * τ <= MAX_MODULE_DIMENSION` polynomials each) into a temporary zeroizing `IssuanceSecret` `SecretWrapper` via `SecretWrapper::try_new` for constant-time `ILatticeRingCapability::unpack_secret_polynomials` decoding, reconstructs `(2ν) × w` `SignedPolynomial` rows into `Mp12TrapdoorSecret::try_new`, and scrubs temporary buffers.
//!   Dependency: `SecretWrapper::expose_secret_bytes`, `SecretWrapper::try_new`, `Mp12TrapdoorDistribution::coefficient_tail_bound`, `ILatticeRingCapability::unpack_secret_polynomials`, `Mp12TrapdoorSecret::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(UnpackTrapdoorSecretSuccessReturn { trapdoor })`.
//! - `BRANCH-PACK-SINGLE-USE-TRAPDOOR-SUCCESS`: Condition: caller supplies validated `payload.trapdoor` and `params.scope: SingleUseScope` (`Unscoped`, `AssetScope`, or `EntitlementScope`), and per-row `2ν × w`-polynomial `pack_trapdoor_secret` packing plus `SingleUseWrapper::try_new` succeed.
//!   Decision: packs `payload.trapdoor` per row (`2ν` rows of `w = ν * τ <= MAX_MODULE_DIMENSION` polynomials each) via `pack_trapdoor_secret` into `SecretFormDescriptor::IssuanceSecret` and moves the resulting `SecretWrapper` into `SingleUseWrapper::try_new` under the matching secret-backed `SingleUseFormDescriptor` variant for `params.scope`.
//!   Dependency: `Mp12TrapdoorEngine::pack_trapdoor_secret`, `SingleUseWrapper::try_new`.
//!   Outcome: returns `Ok(PackSingleUseTrapdoorSecretSuccessReturn { single_use_wrapper })`.
//! - `BRANCH-INSPECT-SINGLE-USE-TRAPDOOR-REFUSAL`: Condition: `payload.single_use_wrapper.inspect_for_receipt(ReceiptInspectionParams { accepted_form: params.accepted_form })` fails (`ReceiptFormMismatch`), `params.accepted_form.material_kind() != Some(SecretMaterialKind::IssuanceSecret)`, `PACKED_TRAPDOOR_MAGIC` or header fields are malformed or disagree with `params.expected_descriptor`, header distribution `coefficient_tail_bound() > MAX_TRAPDOOR_COEFF_ABS_BOUND` (`16_384`), byte length mismatches the header plus `2ν` packed `w`-polynomial row slices, or a per-row `SecretWrapper::try_new` or `ILatticeRingCapability::unpack_secret_polynomials` call fails.
//!   Decision: inspects `payload.single_use_wrapper` non-consumingly by shared reference, validates header framing, `expected_descriptor`, and `MAX_TRAPDOOR_COEFF_ABS_BOUND` ahead of per-row unpacking through temporary zeroizing `IssuanceSecret` `SecretWrapper`s (`SecretWrapper::try_new`), scrubs any temporary decode buffers via `zeroize::Zeroize`, and leaves `payload.single_use_wrapper` unconsumed for caller move recovery.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `SingleUseFormDescriptor::material_kind`, `Mp12TrapdoorDistribution::coefficient_tail_bound`, `SecretWrapper::try_new`, `ILatticeRingCapability::unpack_secret_polynomials`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Mp12TrapdoorError)` (`SingleUseWrapper`, `PackedTrapdoorHeaderInvalid`, `GadgetDescriptorMismatch`, `TrapdoorDistributionBoundExceedsMaximum`, `SecretWrapper`, or `LatticeRing`) without consuming `payload.single_use_wrapper`.
//! - `BRANCH-INSPECT-SINGLE-USE-TRAPDOOR-SUCCESS`: Condition: `payload.single_use_wrapper.inspect_for_receipt` matches `params.accepted_form` (`IssuanceSecret`), header matches `params.expected_descriptor` with distribution `coefficient_tail_bound() <= MAX_TRAPDOOR_COEFF_ABS_BOUND` and exact `2ν × w`-polynomial byte length, and all `2ν` per-row `SecretWrapper::try_new` and constant-time `ILatticeRingCapability::unpack_secret_polynomials` calls succeed.
//!   Decision: borrows the wrapped `IssuanceSecret` bytes in place without cloning or consuming `payload.single_use_wrapper`, unpacks all `2ν` rows (`w = ν * τ <= MAX_MODULE_DIMENSION` polynomials per row) via temporary zeroizing `IssuanceSecret` `SecretWrapper`s (`SecretWrapper::try_new`) and `ILatticeRingCapability::unpack_secret_polynomials`, scrubs temporary row buffers, and reconstructs `Mp12TrapdoorSecret::try_new`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `Mp12TrapdoorDistribution::coefficient_tail_bound`, `SecretWrapper::try_new`, `ILatticeRingCapability::unpack_secret_polynomials`, `Mp12TrapdoorSecret::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(InspectSingleUseTrapdoorSecretSuccessReturn { trapdoor })` while leaving `payload.single_use_wrapper` unconsumed.
//!
//! Branches (`run_mp12_trapdoor_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `C: IMp12TrapdoorCapability` violates any `Mp12TrapdoorConformanceCheck` law (`DeterministicABarExpansionAndGenTrapIdentity`, `ErasedRzHintKernelIdentityAndZeroization`, `PlantedBezoutHintKernelAndSpectralPositivity`, `SampleGPreimageIdentityAndGaussianNormBounds`, `SampleDPerturbationAndExtendedPreimageLaws`, `SingleUseCoinPreEffectRecoveryAndCommitConsumption`, or `TrapdoorSecretPackingRoundTripAndRedactionSafety`) across persisted regression cases, boundary extremes, or deterministic `SHAKE256`-seeded samples over `E93` and `E94` `FiveModEight` and `IncompleteNttNative` parameter rings.
//!   Decision: conformance runner halts at the violated law and records the offending check, descriptor parameters, and sample index in `Mp12TrapdoorConformanceError`.
//!   Dependency: `IMp12TrapdoorCapability` methods, `build_secret_wrapper`, `build_single_use_wrapper`.
//!   Outcome: returns `Err(Mp12TrapdoorConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `C: IMp12TrapdoorCapability` satisfies all `7` `Mp12TrapdoorConformanceCheck` laws across persisted regression cases, boundary extremes, and deterministic `SHAKE256`-seeded samples over `Primary256` and `Subring128`.
//!   Decision: all `GenTrap`, `R_Z`-erased and Planted-Bézout `(1 + f g, f)` hint-column, `SampleG`, Schur-complement `SampleD` / `sample_d_extended`, single-use move-recovery, and `SecretWrapper` / `SingleUseWrapper` `T_0` packing conformance checks (`CR-07`, `CR-08`, `E93`, `E94`) complete without discrepancy.
//!   Dependency: `IMp12TrapdoorCapability` methods, `build_secret_wrapper`, `build_single_use_wrapper`.
//!   Outcome: returns `Ok(Mp12TrapdoorConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `Mp12TrapdoorDistributionKind`, `Mp12TrapdoorDistribution`, `Mp12HintColumnKind`, and `#[cfg(any(test, feature = "test-support"))]` `Mp12TrapdoorConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `Mp12TrapdoorDistributionKind`, `Mp12TrapdoorDistribution`, `Mp12HintColumnKind`, or `Mp12TrapdoorConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `tag` on `Mp12TrapdoorDistributionKind` and `Mp12HintColumnKind`) order matching its `ALL` slice or parameterized `GaussianWidth` tuple.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod cholesky_plan;
mod cyclotomic_q30;
mod descriptors;
mod error_fmt;
mod gentrap_and_hints;
mod hint_columns;
mod interface;
mod interface_error;
mod interface_ops;
mod interface_packing;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_bundles_and_recovery;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_sampling_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_packing_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_sampling_packing_ops;
mod online_sample_d;
mod perturbation_cholesky;
mod relation_verifiers;
mod sample_g;
mod secret_containers;
mod secret_packing;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_containers_and_errors;
#[cfg(test)]
mod test_gentrap_and_hints;
#[cfg(test)]
mod test_hints;
#[cfg(test)]
mod test_packing;
#[cfg(test)]
mod test_public_bundles;
#[cfg(test)]
mod test_sample_g;
#[cfg(test)]
mod test_sampling_and_packing;
mod uint256_widths;

pub use self::interface::{
    DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_DENOMINATOR, DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_NUMERATOR,
    DEFAULT_M2_CONST_COEFF, DEFAULT_M2_X_COEFF, HINT_COLUMN_COUNT, MAX_BEZOUT_SPECTRAL_TRIALS,
    MAX_GADGET_BASE, MAX_SPECTRAL_RATIO_DENOMINATOR, MAX_TRAPDOOR_COEFF_ABS_BOUND,
    MAX_TRAPDOOR_RANK, MIN_GADGET_BASE, MIN_TRAPDOOR_RANK, Mp12ErasedRzHintBundle,
    Mp12ErasedRzHintBundleConstructorParams, Mp12ErasedRzHintBundleTryNewReturn,
    Mp12GadgetDescriptor, Mp12GadgetDescriptorConstructorParams, Mp12GadgetDescriptorTryNewReturn,
    Mp12HintBundleRef, Mp12HintColumnKind, Mp12HintColumnKindTryFromNameReturn,
    Mp12OnlineSampleError, Mp12Perturbation, Mp12PerturbationConstructorParams,
    Mp12PerturbationTryNewReturn, Mp12PlantedBezoutHintBundle,
    Mp12PlantedBezoutHintBundleConstructorParams, Mp12PlantedBezoutHintBundleTryNewReturn,
    Mp12PublicParityMatrix, Mp12PublicParityMatrixConstructorParams,
    Mp12PublicParityMatrixTryNewReturn, Mp12SingleUseCoinError, Mp12TrapdoorDistribution,
    Mp12TrapdoorDistributionKind, Mp12TrapdoorDistributionKindTryFromNameReturn, Mp12TrapdoorError,
    Mp12TrapdoorSecret, Mp12TrapdoorSecretConstructorParams, Mp12TrapdoorSecretTryNewReturn,
    PACKED_TRAPDOOR_MAGIC, PERTURBATION_FINE_GRID_SHIFT, PERTURBATION_ROUNDING_STD_DENOMINATOR,
    PERTURBATION_ROUNDING_STD_NUMERATOR, RecoveredOnlineSampleInputs, SAMPLE_G_WIDTH_SCALE,
    SMOOTHING_STD_DENOMINATOR, SMOOTHING_STD_NUMERATOR, SpectralRatioBound,
    SpectralRatioBoundConstructorParams, SpectralRatioBoundTryNewReturn,
    TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};
pub use self::interface_ops::{
    CompleteSampleDParams, CompleteSampleDPayload, CompleteSampleDReturn,
    CompleteSampleDSuccessReturn, ExpandABarPrimeParams, ExpandABarPrimePayload,
    ExpandABarPrimeReturn, ExpandABarPrimeSuccessReturn, GenTrapParams, GenTrapPayload,
    GenTrapReturn, GenTrapSuccessReturn, GenerateErasedRzHintColumnsParams,
    GenerateErasedRzHintColumnsPayload, GenerateErasedRzHintColumnsReturn,
    GenerateErasedRzHintColumnsSuccessReturn, IMp12TrapdoorCapability,
    InspectSingleUseTrapdoorSecretParams, InspectSingleUseTrapdoorSecretPayload,
    InspectSingleUseTrapdoorSecretReturn, InspectSingleUseTrapdoorSecretSuccessReturn,
    Mp12TrapdoorEngine, Mp12TrapdoorEngineConstructorParams, PackSingleUseTrapdoorSecretParams,
    PackSingleUseTrapdoorSecretPayload, PackSingleUseTrapdoorSecretReturn,
    PackSingleUseTrapdoorSecretSuccessReturn, PackTrapdoorSecretParams, PackTrapdoorSecretPayload,
    PackTrapdoorSecretReturn, PackTrapdoorSecretSuccessReturn, PlantBezoutHintColumnsParams,
    PlantBezoutHintColumnsPayload, PlantBezoutHintColumnsReturn,
    PlantBezoutHintColumnsSuccessReturn, SampleDExtendedParams, SampleDExtendedPayload,
    SampleDExtendedReturn, SampleDExtendedSuccessReturn, SampleDParams, SampleDPayload,
    SampleDReturn, SampleDSuccessReturn, SampleGParams, SampleGPayload, SampleGReturn,
    SampleGSuccessReturn, SamplePerturbationParams, SamplePerturbationPayload,
    SamplePerturbationReturn, SamplePerturbationSuccessReturn, UnpackTrapdoorSecretParams,
    UnpackTrapdoorSecretPayload, UnpackTrapdoorSecretReturn, UnpackTrapdoorSecretSuccessReturn,
    VerifyHintKernelRelationParams, VerifyHintKernelRelationPayload,
    VerifyHintKernelRelationReturn, VerifyHintKernelRelationSuccessReturn,
    VerifyTrapdoorRelationParams, VerifyTrapdoorRelationPayload, VerifyTrapdoorRelationReturn,
    VerifyTrapdoorRelationSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Mp12ErasedRzHintBundleConstructorParamsOverrides,
    Mp12GadgetDescriptorConstructorParamsOverrides, Mp12OnlineSampleErrorOverrides,
    Mp12PerturbationConstructorParamsOverrides,
    Mp12PlantedBezoutHintBundleConstructorParamsOverrides,
    Mp12PublicParityMatrixConstructorParamsOverrides, Mp12SingleUseCoinErrorOverrides,
    Mp12TrapdoorEngineConstructorParamsOverrides, Mp12TrapdoorSecretConstructorParamsOverrides,
    RecoveredOnlineSampleInputsOverrides, SpectralRatioBoundConstructorParamsOverrides,
    build_mp12_erased_rz_hint_bundle, build_mp12_erased_rz_hint_bundle_constructor_params,
    build_mp12_gadget_descriptor, build_mp12_gadget_descriptor_constructor_params,
    build_mp12_online_sample_error, build_mp12_perturbation,
    build_mp12_perturbation_constructor_params, build_mp12_planted_bezout_hint_bundle,
    build_mp12_planted_bezout_hint_bundle_constructor_params, build_mp12_public_parity_matrix,
    build_mp12_public_parity_matrix_constructor_params, build_mp12_single_use_coin_error,
    build_mp12_trapdoor_engine, build_mp12_trapdoor_engine_constructor_params,
    build_mp12_trapdoor_secret, build_mp12_trapdoor_secret_constructor_params,
    build_recovered_online_sample_inputs, build_spectral_ratio_bound,
    build_spectral_ratio_bound_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    Mp12TrapdoorConformanceCheck, Mp12TrapdoorConformanceDeps,
    Mp12TrapdoorConformanceDepsOverrides, Mp12TrapdoorConformanceError,
    Mp12TrapdoorConformanceParams, Mp12TrapdoorConformanceParamsOverrides,
    Mp12TrapdoorConformancePayload, Mp12TrapdoorConformancePayloadOverrides,
    Mp12TrapdoorConformanceRegressionCase, Mp12TrapdoorConformanceRegressionCaseOverrides,
    Mp12TrapdoorConformanceReturn, Mp12TrapdoorConformanceSuccessReturn,
    Mp12TrapdoorConformanceSuccessReturnOverrides, build_mp12_trapdoor_conformance_deps,
    build_mp12_trapdoor_conformance_params, build_mp12_trapdoor_conformance_payload,
    build_mp12_trapdoor_conformance_regression_case,
    build_mp12_trapdoor_conformance_success_return, run_mp12_trapdoor_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_ops::{
    ExpandABarPrimeParamsOverrides, ExpandABarPrimePayloadOverrides,
    ExpandABarPrimeSuccessReturnOverrides, GenTrapParamsOverrides, GenTrapPayloadOverrides,
    GenTrapSuccessReturnOverrides, GenerateErasedRzHintColumnsParamsOverrides,
    GenerateErasedRzHintColumnsPayloadOverrides, GenerateErasedRzHintColumnsSuccessReturnOverrides,
    PlantBezoutHintColumnsParamsOverrides, PlantBezoutHintColumnsPayloadOverrides,
    PlantBezoutHintColumnsSuccessReturnOverrides, SampleGParamsOverrides, SampleGPayloadOverrides,
    SampleGSuccessReturnOverrides, VerifyHintKernelRelationParamsOverrides,
    VerifyHintKernelRelationPayloadOverrides, VerifyHintKernelRelationSuccessReturnOverrides,
    VerifyTrapdoorRelationParamsOverrides, VerifyTrapdoorRelationPayloadOverrides,
    VerifyTrapdoorRelationSuccessReturnOverrides, build_expand_a_bar_prime_params,
    build_expand_a_bar_prime_payload, build_expand_a_bar_prime_success_return,
    build_gen_trap_params, build_gen_trap_payload, build_gen_trap_success_return,
    build_generate_erased_rz_hint_columns_params, build_generate_erased_rz_hint_columns_payload,
    build_generate_erased_rz_hint_columns_success_return, build_plant_bezout_hint_columns_params,
    build_plant_bezout_hint_columns_payload, build_plant_bezout_hint_columns_success_return,
    build_sample_g_params, build_sample_g_payload, build_sample_g_success_return,
    build_verify_hint_kernel_relation_params, build_verify_hint_kernel_relation_payload,
    build_verify_hint_kernel_relation_success_return, build_verify_trapdoor_relation_params,
    build_verify_trapdoor_relation_payload, build_verify_trapdoor_relation_success_return,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_sampling_packing_ops::{
    CompleteSampleDParamsOverrides, CompleteSampleDPayloadOverrides,
    CompleteSampleDSuccessReturnOverrides, InspectSingleUseTrapdoorSecretParamsOverrides,
    InspectSingleUseTrapdoorSecretPayloadOverrides,
    InspectSingleUseTrapdoorSecretSuccessReturnOverrides,
    PackSingleUseTrapdoorSecretParamsOverrides, PackSingleUseTrapdoorSecretPayloadOverrides,
    PackSingleUseTrapdoorSecretSuccessReturnOverrides, PackTrapdoorSecretParamsOverrides,
    PackTrapdoorSecretPayloadOverrides, PackTrapdoorSecretSuccessReturnOverrides,
    SampleDExtendedParamsOverrides, SampleDExtendedPayloadOverrides,
    SampleDExtendedSuccessReturnOverrides, SampleDParamsOverrides, SampleDPayloadOverrides,
    SampleDSuccessReturnOverrides, SamplePerturbationParamsOverrides,
    SamplePerturbationPayloadOverrides, SamplePerturbationSuccessReturnOverrides,
    UnpackTrapdoorSecretParamsOverrides, UnpackTrapdoorSecretPayloadOverrides,
    UnpackTrapdoorSecretSuccessReturnOverrides, build_complete_sample_d_params,
    build_complete_sample_d_payload, build_complete_sample_d_success_return,
    build_inspect_single_use_trapdoor_secret_params,
    build_inspect_single_use_trapdoor_secret_payload,
    build_inspect_single_use_trapdoor_secret_success_return,
    build_pack_single_use_trapdoor_secret_params, build_pack_single_use_trapdoor_secret_payload,
    build_pack_single_use_trapdoor_secret_success_return, build_pack_trapdoor_secret_params,
    build_pack_trapdoor_secret_payload, build_pack_trapdoor_secret_success_return,
    build_sample_d_extended_params, build_sample_d_extended_payload,
    build_sample_d_extended_success_return, build_sample_d_params, build_sample_d_payload,
    build_sample_d_success_return, build_sample_perturbation_params,
    build_sample_perturbation_payload, build_sample_perturbation_success_return,
    build_unpack_trapdoor_secret_params, build_unpack_trapdoor_secret_payload,
    build_unpack_trapdoor_secret_success_return,
};
