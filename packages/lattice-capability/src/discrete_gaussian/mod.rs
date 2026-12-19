//! Deterministic `SHAKE256`-seeded constant-time discrete Gaussian, integer coset, centered binomial, and ternary sampling algebraic capability over [`boundary_wrappers::secret_wrapper`] and [`crate::ntt_ring`].
//!
//! This algebraic-capability folder sits inside `lattice-capability` strictly below post-quantum and `Alternative D` concrete packages and `adapter-chain-pq` (excluded from shared-product, `*-port`, and workflow-orchestrator packages), carrying zero `pairing-capability` or process-boundary port dependency and never sending raw algebraic values across a family boundary outside an owning product wrapper's canonical encoding.
//!
//! Algebraic and constant-time rationales:
//! - Pure-integer rational `(σ, c)` parameterization with zero IEEE-754 floating-point arithmetic: `C12-MP` `G_FO` derandomized encapsulation and 0-byte `FO` capsule re-encryption (`CR-08`, `E93`, `E94`) require bit-for-bit identical polynomial outputs across every CPU architecture.
//!   Representing standard deviation `σ = numerator / denominator` (`ρ_{σ, c}(z) ∝ exp(-(z - c)^2 / (2 σ^2))`, standard-deviation units where `CBD_2` has `σ = 1`) and 1D coset centers `c = numerator / denominator` as exact checked integer rationals eliminates FPU rounding drift across `[MP12]` (`σ_{R0} = 1.5`, `σ_a ≈ 3×10^5`), `C12-MP` (`σ_{x0} = 2.0`, `σ_sale = 9.0`, `σ_sale / 2 = 4.5`, `σ_{x1} ≈ 1.5×10^4`), and `E77`/`E84` masking (`stdev1`, `stdeve` up to `2^{45}`).
//!   Reducing `c = k + f` (`k = floor(c) ∈ Z`, `f = frac_num / denominator ∈ [0, 1)`) via `128`-step constant-time bitwise shift-subtract Euclidean division and evaluating `exp(-Δ)` via pure `u128` fixed-point Horner polynomials and constant-time bit shifts eliminates variable-latency hardware division on secret centers.
//! - Two-regime constant-time `D_{Z, σ, f}` execution over `tiny-keccak` `SHAKE256` and `subtle`: for `σ <= 8` (`DIRECT_CDF_MAX_STD_DEV`), subtracting `d_sq_min = min(frac_num^2, (denominator - frac_num)^2)` keeps the modal weight non-underflowing even at narrow widths (`σ = 1/16`, `f = 1/2`) and inverts the dynamic `128`-bit CDF over `-ceil(20 σ)..=(ceil(20 σ) + 1)` (`<= 322` points) in one `256`-bit XOF draw with zero rejection.
//!   For `8 < σ <= 2^{45}`, a `320`-bucket power-of-two grid `y = q * 2^k + r` (`σ / 8 <= 2^k < σ / 4`, `f`-independent bucket envelope `d_min(q)`) achieves `> 83%` single-trial acceptance so `WIDE_REJECTION_TRIAL_BUDGET = 104` fixed oblivious trials via `subtle::ConditionallySelectable` hold trial-exhaustion mass `< 2^{-265}` and `20 σ` tail mass `< 2^{-288}`, keeping timing, memory addresses, and `SHAKE256` squeeze counts independent of secret inputs (`CR-07`).
//! - Injective `SHAKE256` transcript framing and constant-time `CBD_2` / ternary samplers: prefixing `"CT-DISCRETE-GAUSSIAN-V1"`, `DiscreteDistributionKind::tag`, canonicalized public width/dimension parameters, length-framed `domain_tag` and `transcript_context`, and `SecretWrapper` classification tags ahead of in-place borrowed secret seed bytes prevents cross-role and cross-coordinate sponge collisions.
//!   `CBD_2` evaluates `(a_0 + a_1) - (b_0 + b_1) ∈ [-2, 2]` from `4` bits per coefficient, uniform ternary compares `256`-bit XOF words against `⌊2^{256}/3⌋` (`0x5555…5555`) and `⌊2·2^{256}/3⌋` (`0xAAAA…AAAA`) with `< 2^{-256}` per-coefficient bias and zero rejection, and fixed-weight ternary (`E94` Planted-Bézout `d̃` weight `8`, `f, g` weight `32`) runs a full-prefix `subtle::ConditionallySelectable::conditional_swap` Fisher–Yates sweep with zero secret-indexed array writes.
//!
//! Requirements:
//! - `CR-07@v2`
//! - `CR-08`
//! - `E93`
//! - `E94`
//!
//! Architectural surface and owned types:
//! - Bounds and verified preset constants (`E93`, `E94`):
//!   `MIN_SAMPLER_SEED_BYTE_LENGTH` (`32`), `MAX_SAMPLER_SEED_BYTE_LENGTH` (`1024`), `MIN_DOMAIN_TAG_BYTE_LENGTH` (`1`), `MAX_DOMAIN_TAG_BYTE_LENGTH` (`256`), `MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH` (`65_536`),
//!   `MAX_GAUSSIAN_WIDTH_DENOMINATOR` (`1_000_000_000`), `MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR` (`1`), `MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR` (`16`), `MAX_GAUSSIAN_STD_DEV` (`35_184_372_088_832`, `1_u64 << 45`),
//!   `DIRECT_CDF_MAX_STD_DEV` (`8`), `GAUSSIAN_TAILCUT_MULTIPLIER` (`20`), `WIDE_REJECTION_TRIAL_BUDGET` (`104`), `MAX_COSET_CENTER_DENOMINATOR` (`4_611_686_018_427_387_903`, `(1_u64 << 62) - 1`),
//!   `MAX_BATCH_SCALAR_COUNT` (`65_536`), `CBD2_ABS_BOUND` (`2`), `TERNARY_ABS_BOUND` (`1`), `C12_TRAPDOOR_STD_NUMERATOR` (`3`), `C12_TRAPDOOR_STD_DENOMINATOR` (`2`), `C12_CAPSULE_X0_STD_NUMERATOR` (`2`),
//!   `C12_CAPSULE_X0_STD_DENOMINATOR` (`1`), `C12_SALE_STD_NUMERATOR` (`9`), `C12_SALE_STD_DENOMINATOR` (`1`), `C12_REISSUE_HALF_STD_NUMERATOR` (`9`), `C12_REISSUE_HALF_STD_DENOMINATOR` (`2`),
//!   `BEZOUT_D_TILDE_TERNARY_WEIGHT` (`8`), and `BEZOUT_FG_TERNARY_WEIGHT` (`32`).
//! - Closed distribution identifier `DiscreteDistributionKind` (`ZeroCenteredGaussian`, `IntegerCosetGaussian`, `CenteredBinomialEta2`, `UniformTernary`, `FixedWeightTernary`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with `DiscreteDistributionKind::ALL` in strictly ascending `Ord` and `tag` order, `DiscreteDistributionKind::name(self) -> &'static str` (`"zero_centered_gaussian"`, `"integer_coset_gaussian"`, `"centered_binomial_eta2"`, `"uniform_ternary"`, `"fixed_weight_ternary"`), `DiscreteDistributionKind::tag(self) -> u8` (`1_u8..=5_u8`), `DiscreteDistributionKind::try_from_name(name: &str) -> DiscreteDistributionKindTryFromNameReturn`, and `TryFrom<&str> for DiscreteDistributionKind`.
//! - Validated width and zeroize-on-drop secret coset/scalar value objects:
//!   - `GaussianWidth` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `gcd`-canonicalized rational standard deviation `numerator / denominator` in `[1/16, 2^{45}]`, constructed exclusively via `GaussianWidth::try_new(params: GaussianWidthConstructorParams) -> GaussianWidthTryNewReturn`, exposing `numerator(&self) -> u64`, `denominator(&self) -> u64`, `uses_direct_cdf(&self) -> bool`, and `tailcut_abs_bound(&self) -> u64`).
//!   - `RationalCosetCenter` (private `numerator: i128` in `(-i128::MAX)..=i128::MAX` and `denominator: u64` in `1..=MAX_COSET_CENTER_DENOMINATOR`, `!Copy`, `Clone`, scrubbed via `zeroize::Zeroize` on `Drop`, constructed exclusively via `RationalCosetCenter::try_new(params: RationalCosetCenterConstructorParams) -> RationalCosetCenterTryNewReturn`, exposing `numerator(&self) -> i128` and `denominator(&self) -> u64`, rendering non-secret `denominator` alone in `Debug`/`Display`, and implementing `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`).
//!   - `CosetScalarSample` (private `value: i64` in `(-i64::MAX)..=i64::MAX`, `!Copy`, `Clone`, scrubbed on `Drop`, constructed exclusively via `CosetScalarSample::try_new(params: CosetScalarSampleConstructorParams) -> CosetScalarSampleTryNewReturn`, exposing `value(&self) -> i64`) and `CosetScalarSamples` (private `Vec<i64>` of length `1..=MAX_BATCH_SCALAR_COUNT` in `(-i64::MAX)..=i64::MAX`, `!Copy`, `Clone`, scrubbed on `Drop`, constructed exclusively via `CosetScalarSamples::try_new(params: CosetScalarSamplesConstructorParams) -> CosetScalarSamplesTryNewReturn`, exposing `samples(&self) -> &[i64]`, `len(&self) -> usize`, and `is_empty(&self) -> bool`), both redacting secret scalar values in `Debug`/`Display` and implementing `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//!   - Behind `#[cfg(test)]`, private thread-local `Drop` observers for `RationalCosetCenter`, `CosetScalarSample`, and `CosetScalarSamples` are gated by thread-local `ARMED: std::cell::Cell<bool>` initialized to `false`: an arming `clear_*` call sets `ARMED` to `true` and clears the snapshot store, each `observe_*` hook returns immediately without copying or retaining dropped values when `ARMED` is `false`, and the following `take_*` call resets `ARMED` to `false` and drains the store so non-zeroization test workloads retain zero dropped-buffer snapshots outside armed assertion windows.
//! - Cohesive algebraic-capability trait `IDiscreteGaussianCapability: Send + Sync` (implemented by stateless `DiscreteGaussianEngine`, constructed via `DiscreteGaussianEngine::new(params: DiscreteGaussianEngineConstructorParams) -> DiscreteGaussianEngine`) exposing fixed 3-arity methods `(&self, params, payload) -> <Method>Return` (`Result<<Method>SuccessReturn, DiscreteGaussianError>`) over `SecretWrapper` (`boundary_wrappers::secret_wrapper`) and `CyclotomicDegree`, `SignedPolynomial`, and `MAX_MODULE_DIMENSION` (`crate::ntt_ring`) with checked integer arithmetic, zeroized XOF buffers, and zero numeric `as` casts:
//!   - Zero-centered discrete Gaussian (`D_{Z^d, σ, 0}`): `sample_gaussian_polynomial` and `sample_gaussian_vector`;
//!   - 1D integer coset discrete Gaussian (`D_{Z, σ, c}` and `∏_i D_{Z, σ, c_i}`): `sample_coset_scalar`, `sample_coset_scalars`, and `sample_coset_polynomial`;
//!   - Centered binomial `CBD_2` (`[-2, 2]^d`, `σ = 1`): `sample_cbd2_polynomial` and `sample_cbd2_vector`;
//!   - Constant-time uniform (`{-1, 0, 1}^d`) and fixed-weight (`‖f‖_1 = w`) ternary: `sample_uniform_ternary_polynomial`, `sample_uniform_ternary_vector`, `sample_fixed_weight_ternary_polynomial`, and `sample_fixed_weight_ternary_vector`.
//! - Secret-free uniquely owned thread-safe error `DiscreteGaussianError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, omitting rejected secret seed bytes, coset numerators, and sampled coefficients with zero shared prefix or suffix): `UnknownDistributionKindName`, `WidthDenominatorOutOfBounds`, `WidthOutOfBounds`, `CosetCenterDenominatorOutOfBounds`, `CosetCenterNumeratorMinOverflow`, `ScalarBatchCountOutOfBounds`, `ScalarSampleMinOverflow`, `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, `TranscriptContextExceedsMaximum`, `ModuleDimensionOutOfBounds`, `TernaryWeightExceedsDegree`, `CosetCenterCountMismatch`, `CosetSampleOverflow`, and `LatticeRing(LatticeRingError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, owned-object `<Type>Overrides` (`Default`, hand-implemented without `T: Default` on generic structs), `build_*` builders for every owned struct, value object, params, payload, and success-return type (handing borrowed references and generic capability handles ahead of `overrides` in field order), deterministic `build_seeded_rational_coset_centers`, and reusable four-slot conformance runner `run_discrete_gaussian_conformance` generic over `C: IDiscreteGaussianCapability` (`DiscreteGaussianConformanceReturn = Result<DiscreteGaussianConformanceSuccessReturn, DiscreteGaussianConformanceError>`) over `DiscreteGaussianConformanceDeps<'_, C>`, `DiscreteGaussianConformanceParams`, `DiscreteGaussianConformancePayload`, `DiscreteGaussianConformanceRegressionCase`, and closed `DiscreteGaussianConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`).
//! - External deterministic `criterion` microbenchmark `src/discrete_gaussian/bench.rs` (`[[bench]] name = "discrete_gaussian"`, `harness = false`, `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs` and exercising only the public and `test-support` surface) measuring synchronous CPU and throughput across direct-CDF (`σ_{R0} = 1.5`, `σ_{x0} = 2.0`) and wide-rejection (`σ_sale = 9.0`, `σ_a = 296_147`, `E77` `stdev1`) Gaussians, `C12-MP` `256`-coefficient 1D coset `reissue` (`σ = 4.5`, `-b_1 / 2`) and `[MP12]` scalar-batch coset draws, `CBD_2`, and uniform plus `E94` weight-`8`/weight-`32` Planted-Bézout fixed-weight ternary sampling (`E93`, `E94`).
//!
//! Branches (`DiscreteDistributionKind::name`, `tag`, and `try_from_name`):
//! - `BRANCH-DIST-KIND-METADATA`: Condition: any closed `DiscreteDistributionKind` variant (`ZeroCenteredGaussian`, `IntegerCosetGaussian`, `CenteredBinomialEta2`, `UniformTernary`, or `FixedWeightTernary`) is queried for its canonical spelling or nonzero `SHAKE256` framing tag.
//!   Decision: exhaustive `match` maps the `5` variants to `("zero_centered_gaussian", 1_u8)`, `("integer_coset_gaussian", 2_u8)`, `("centered_binomial_eta2", 3_u8)`, `("uniform_ternary", 4_u8)`, and `("fixed_weight_ternary", 5_u8)`.
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str` spelling or `u8` framing tag.
//! - `BRANCH-DIST-KIND-NAME-KNOWN`: Condition: boundary `name` matches one of the `5` canonical spellings in `DiscreteDistributionKind::ALL`.
//!   Decision: total spelling scan matches the unique `DiscreteDistributionKind` variant owning `name`.
//!   Dependency: `DiscreteDistributionKind::name`.
//!   Outcome: returns `Ok(DiscreteDistributionKind)` for `name`.
//! - `BRANCH-DIST-KIND-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `DiscreteDistributionKind::ALL`.
//!   Decision: spelling scan exhausts `DiscreteDistributionKind::ALL` without match.
//!   Dependency: `DiscreteDistributionKind::name`.
//!   Outcome: returns `Err(DiscreteGaussianError::UnknownDistributionKindName { unrecognized_name })`.
//!
//! Branches (`GaussianWidth::try_new`, `uses_direct_cdf`, and `tailcut_abs_bound`):
//! - `BRANCH-WIDTH-DENOMINATOR-OUT-OF-BOUNDS`: Condition: `params.denominator == 0` or `params.denominator > MAX_GAUSSIAN_WIDTH_DENOMINATOR` (`1_000_000_000`).
//!   Decision: denominator range guard refuses zero or over-limit rational denominator ahead of ratio comparison.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::WidthDenominatorOutOfBounds { min_denominator: 1, max_denominator: MAX_GAUSSIAN_WIDTH_DENOMINATOR, actual_denominator: params.denominator })`.
//! - `BRANCH-WIDTH-VALUE-OUT-OF-BOUNDS`: Condition: `params.denominator` lies within `1..=MAX_GAUSSIAN_WIDTH_DENOMINATOR`, and checked `u128` cross-multiplication shows `params.numerator / params.denominator < 1 / 16` or `params.numerator / params.denominator > MAX_GAUSSIAN_STD_DEV` (`1_u64 << 45`).
//!   Decision: exact `u128` ratio guard refuses zero, sub-minimum, or over-ceiling standard deviation without floating-point rounding.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::WidthOutOfBounds { numerator: params.numerator, denominator: params.denominator, min_numerator: MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR, min_denominator: MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR, max_std_dev: MAX_GAUSSIAN_STD_DEV })`.
//! - `BRANCH-WIDTH-VALID`: Condition: `params.denominator` lies within `1..=MAX_GAUSSIAN_WIDTH_DENOMINATOR` and `params.numerator / params.denominator` lies within `[1/16, 2^{45}]`.
//!   Decision: divides `params.numerator` and `params.denominator` by their greatest common divisor so equal rational widths canonicalize to identical `(numerator, denominator)` fields.
//!   Dependency: none.
//!   Outcome: returns `Ok(GaussianWidth)`.
//! - `BRANCH-WIDTH-REGIME-AND-TAILCUT`: Condition: validated `GaussianWidth` is queried via `uses_direct_cdf` or `tailcut_abs_bound`.
//!   Decision: `uses_direct_cdf` checks `u128::from(numerator) <= u128::from(DIRECT_CDF_MAX_STD_DEV) * u128::from(denominator)`, and `tailcut_abs_bound` computes `ceil(20 * numerator / denominator)` via checked `u128` ceiling arithmetic and `u64::try_from`.
//!   Dependency: none.
//!   Outcome: returns the regime `bool` or exact `u64` tailcut bound.
//!
//! Branches (`RationalCosetCenter::try_new`, `CosetScalarSample::try_new`, `CosetScalarSamples::try_new`, zeroization, diagnostic redaction, and `DiscreteGaussianError::fmt`):
//! - `BRANCH-COSET-CENTER-DENOMINATOR-OUT-OF-BOUNDS`: Condition: `params.denominator == 0` or `params.denominator > MAX_COSET_CENTER_DENOMINATOR` (`(1_u64 << 62) - 1`).
//!   Decision: denominator guard refuses invalid rational scale and scrubs `params.numerator` in place before returning.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.numerator` and returns `Err(DiscreteGaussianError::CosetCenterDenominatorOutOfBounds { min_denominator: 1, max_denominator: MAX_COSET_CENTER_DENOMINATOR, actual_denominator: params.denominator })`.
//! - `BRANCH-COSET-CENTER-NUMERATOR-MIN-OVERFLOW`: Condition: `params.denominator` lies within `1..=MAX_COSET_CENTER_DENOMINATOR` and `params.numerator == i128::MIN`.
//!   Decision: rejects `i128::MIN` so unsigned magnitude extraction in `128`-bit constant-time Euclidean reduction is overflow-free, scrubbing `params.numerator` in place and omitting its value from the error.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.numerator` and returns `Err(DiscreteGaussianError::CosetCenterNumeratorMinOverflow)`.
//! - `BRANCH-COSET-CENTER-VALID`: Condition: `params.denominator` lies within `1..=MAX_COSET_CENTER_DENOMINATOR` and `params.numerator` lies within `(-i128::MAX)..=i128::MAX`.
//!   Decision: admits `(numerator, denominator)` into zeroize-on-drop `RationalCosetCenter` custody.
//!   Dependency: none.
//!   Outcome: returns `Ok(RationalCosetCenter)`.
//! - `BRANCH-SCALAR-SAMPLE-MIN-OVERFLOW`: Condition: `CosetScalarSample::try_new` receives `params.value == i64::MIN`.
//!   Decision: rejects `i64::MIN`, scrubs `params.value` in place, and omits the secret scalar from the error.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.value` and returns `Err(DiscreteGaussianError::ScalarSampleMinOverflow { index: 0 })`.
//! - `BRANCH-SCALAR-SAMPLE-VALID`: Condition: `CosetScalarSample::try_new` receives `params.value` within `(-i64::MAX)..=i64::MAX`.
//!   Decision: admits `value` into zeroize-on-drop `CosetScalarSample` custody.
//!   Dependency: none.
//!   Outcome: returns `Ok(CosetScalarSample)`.
//! - `BRANCH-SCALAR-BATCH-COUNT-OUT-OF-BOUNDS`: Condition: `CosetScalarSamples::try_new` receives `params.samples.is_empty()` or `params.samples.len() > MAX_BATCH_SCALAR_COUNT` (`65_536`).
//!   Decision: batch-arity guard scrubs `params.samples` in place and refuses empty or over-limit scalar vectors.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.samples` and returns `Err(DiscreteGaussianError::ScalarBatchCountOutOfBounds { min_count: 1, max_count: MAX_BATCH_SCALAR_COUNT, actual_count })`.
//! - `BRANCH-SCALAR-BATCH-LOWEST-INDEX-MIN-OVERFLOW`: Condition: `params.samples.len()` lies within `1..=MAX_BATCH_SCALAR_COUNT` and at least one entry equals `i64::MIN`.
//!   Decision: constant-time full-slice scan records the lowest offending `index` via `subtle::ConditionallySelectable`, scrubs `params.samples` in place, and omits secret entries from the error.
//!   Dependency: `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.samples` and returns `Err(DiscreteGaussianError::ScalarSampleMinOverflow { index })`.
//! - `BRANCH-SCALAR-BATCH-VALID`: Condition: `params.samples.len()` lies within `1..=MAX_BATCH_SCALAR_COUNT` and every entry lies within `(-i64::MAX)..=i64::MAX`.
//!   Decision: moves `params.samples` directly into zeroize-on-drop `CosetScalarSamples` custody without copying.
//!   Dependency: none.
//!   Outcome: returns `Ok(CosetScalarSamples)`.
//! - `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2`: Condition: `RationalCosetCenter`, `CosetScalarSample`, or `CosetScalarSamples` is formatted via `Debug`/`Display`, drops (inside or outside an armed `#[cfg(test)]` `clear_*`..`take_*` zeroization assertion window), or is compared under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Debug`/`Display` render non-secret `denominator` or sample count alone, `Drop` scrubs private fields/buffers via `zeroize::Zeroize` while `#[cfg(test)]` `observe_*` hooks check thread-local `ARMED: std::cell::Cell<bool>` (`false` by default, set `true` by `clear_*`, and reset `false` with store drain by `take_*`) and return immediately without copying when `ARMED` is `false`, and test-only `ct_eq`/`eq` compare metadata and secret bytes in constant time without early branching.
//!   Dependency: `zeroize::Zeroize::zeroize`, `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: writes secret-free diagnostics, zeroes released memory on drop (recording post-scrub snapshots during armed `#[cfg(test)]` `clear_*`..`take_*` assertion windows and retaining zero dropped-buffer snapshots when `ARMED` is `false`), or returns constant-time equality result.
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `DiscreteGaussianError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders non-secret structural bounds, counts, degrees, or indices, or delegates intact to `LatticeRingError::fmt`.
//!   Dependency: `LatticeRingError::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`DiscreteGaussianEngine::new`):
//! - `BRANCH-ENGINE-NEW`: Condition: caller supplies `DiscreteGaussianEngineConstructorParams`.
//!   Decision: constructs stateless deterministic `IDiscreteGaussianCapability` implementation.
//!   Dependency: none.
//!   Outcome: returns `DiscreteGaussianEngine`.
//!
//! Branches (`DiscreteGaussianEngine::sample_gaussian_polynomial` and `sample_gaussian_vector`):
//! - `BRANCH-GAUSSIAN-POLY-SEED-LENGTH-OUT-OF-BOUNDS`: Condition: `payload.seed.form_descriptor().declared_byte_length()` is `< MIN_SAMPLER_SEED_BYTE_LENGTH` (`32`) or `> MAX_SAMPLER_SEED_BYTE_LENGTH` (`1024`).
//!   Decision: seed-width guard inspects `SecretFormDescriptor::declared_byte_length` and refuses under-entropy or oversized seeds without exposing secret bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(DiscreteGaussianError::SeedByteLengthOutOfBounds { min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH, max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH, actual_byte_length })`.
//! - `BRANCH-GAUSSIAN-POLY-EMPTY-DOMAIN-TAG`: Condition: seed byte length lies within `32..=1024` and `payload.domain_tag.is_empty()`.
//!   Decision: domain-separation guard refuses empty caller domain tag before sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::EmptyDomainTag)`.
//! - `BRANCH-GAUSSIAN-POLY-DOMAIN-TAG-EXCEEDS-MAXIMUM`: Condition: seed byte length lies within `32..=1024` and `payload.domain_tag.len() > MAX_DOMAIN_TAG_BYTE_LENGTH` (`256`).
//!   Decision: domain-tag ceiling guard refuses oversized tag before sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::DomainTagExceedsMaximum { max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH, actual_byte_length: payload.domain_tag.len() })`.
//! - `BRANCH-GAUSSIAN-POLY-CONTEXT-EXCEEDS-MAXIMUM`: Condition: seed and `domain_tag` lengths are valid and `payload.transcript_context.len() > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH` (`65_536`).
//!   Decision: context ceiling guard refuses oversized public transcript context before sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::TranscriptContextExceedsMaximum { max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, actual_byte_length: payload.transcript_context.len() })`.
//! - `BRANCH-GAUSSIAN-POLY-DIRECT-CDF-SUCCESS`: Condition: seed, `domain_tag`, and `transcript_context` lengths are valid and `params.width.uses_direct_cdf()` is `true` (`σ <= 8`).
//!   Decision: absorbs the `ZeroCenteredGaussian` `SHAKE256` frame (`"CT-DISCRETE-GAUSSIAN-V1"`, canonical `(numerator, denominator)`, `params.degree`, `params.stream_counter`, length-framed `domain_tag` and `transcript_context`, and `payload.seed.expose_secret_bytes()`), inverts the constant-time `128`-bit CDF over `-tailcut..=tailcut` for all `d` coefficients via `subtle::ConditionallySelectable`, scrubs XOF buffers, and constructs `SignedPolynomial`.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SampleGaussianPolynomialSuccessReturn { polynomial })`.
//! - `BRANCH-GAUSSIAN-POLY-WIDE-REJECTION-SUCCESS`: Condition: seed, `domain_tag`, and `transcript_context` lengths are valid and `params.width.uses_direct_cdf()` is `false` (`8 < σ <= 2^{45}`).
//!   Decision: absorbs the `ZeroCenteredGaussian` `SHAKE256` frame and executes `WIDE_REJECTION_TRIAL_BUDGET` (`104`) constant-time oblivious `320`-bucket power-of-two grid (`σ / 8 <= 2^k < σ / 4`) trials per coefficient via fixed-point `u128` Horner `exp` and `subtle::ConditionallySelectable`, scrubbing XOF buffers and constructing `SignedPolynomial`.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SampleGaussianPolynomialSuccessReturn { polynomial })`.
//! - `BRANCH-GAUSSIAN-VECTOR-DIMENSION-OUT-OF-BOUNDS`: Condition: `params.polynomial_count == 0` or `params.polynomial_count > MAX_MODULE_DIMENSION` (`256`).
//!   Decision: module dimension guard refuses empty or over-limit vector arity ahead of seed/tag checks and sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::ModuleDimensionOutOfBounds { min_dimension: 1, max_dimension: MAX_MODULE_DIMENSION, actual_dimension: params.polynomial_count })`.
//! - `BRANCH-GAUSSIAN-VECTOR-DELEGATION-FAILURE`: Condition: `params.polynomial_count` lies within `1..=MAX_MODULE_DIMENSION`, and seed byte length, `domain_tag`, or `transcript_context` fails validation.
//!   Decision: surfaces the underlying input-bound `DiscreteGaussianError` unchanged before emitting any polynomial.
//!   Dependency: `DiscreteGaussianEngine::sample_gaussian_polynomial`.
//!   Outcome: returns `Err(DiscreteGaussianError)` carrying the exact validation error intact.
//! - `BRANCH-GAUSSIAN-VECTOR-SUCCESS`: Condition: `params.polynomial_count` lies within `1..=MAX_MODULE_DIMENSION` and seed, `domain_tag`, and `transcript_context` lengths are valid.
//!   Decision: samples `params.polynomial_count` independent zeroize-on-drop `SignedPolynomial` elements with distinct per-polynomial index framing across `0..params.polynomial_count`.
//!   Dependency: `DiscreteGaussianEngine::sample_gaussian_polynomial`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SampleGaussianVectorSuccessReturn { polynomials })`.
//!
//! Branches (`DiscreteGaussianEngine::sample_coset_scalars`, `sample_coset_scalar`, and `sample_coset_polynomial`):
//! - `BRANCH-COSET-SCALARS-COUNT-OUT-OF-BOUNDS`: Condition: `payload.coset_centers.is_empty()` or `payload.coset_centers.len() > MAX_BATCH_SCALAR_COUNT` (`65_536`).
//!   Decision: scalar batch-arity guard refuses empty or over-limit coset-center slices ahead of seed/tag checks and sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::ScalarBatchCountOutOfBounds { min_count: 1, max_count: MAX_BATCH_SCALAR_COUNT, actual_count: payload.coset_centers.len() })`.
//! - `BRANCH-COSET-SCALARS-INPUT-BOUNDS-REFUSAL`: Condition: `payload.coset_centers.len()` lies within `1..=MAX_BATCH_SCALAR_COUNT`, and `payload.seed` byte length falls outside `32..=1024`, `payload.domain_tag` is empty or `> 256` bytes, or `payload.transcript_context` exceeds `65_536` bytes.
//!   Decision: checks seed byte length, non-empty/bounded `domain_tag`, and bounded `transcript_context` in order and refuses invalid framing inputs without exposing secret bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(DiscreteGaussianError)` (`SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-COSET-SCALARS-OVERFLOW`: Condition: batch count and framing inputs are valid, and at least one coordinate's shifted draw `floor_center + i128::from(offset)` falls outside `(-i64::MAX)..=i64::MAX`.
//!   Decision: completes the batch in constant time, records the lowest overflowing `index` via `subtle::ConditionallySelectable` without early secret-dependent exit, scrubs all working buffers via `zeroize::Zeroize`, and omits secret values from the error.
//!   Dependency: `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(DiscreteGaussianError::CosetSampleOverflow { index })`.
//! - `BRANCH-COSET-SCALARS-DIRECT-CDF-SUCCESS`: Condition: batch count and framing inputs are valid, `params.width.uses_direct_cdf()` is `true` (`σ <= 8`), and every shifted draw fits within `(-i64::MAX)..=i64::MAX`.
//!   Decision: decomposes each `RationalCosetCenter` into `(floor_center, frac_num)` via `128`-step constant-time bitwise Euclidean division, draws `offset ∼ D_{Z, σ, frac_num / denominator}` via `d_sq_min`-shifted `128`-bit dynamic CDF inversion over `-tailcut..=(tailcut + 1)` from the `IntegerCosetGaussian` `SHAKE256` stream, scrubs XOF buffers, and wraps the batch in `CosetScalarSamples`.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`, `CosetScalarSamples::try_new`.
//!   Outcome: returns `Ok(SampleCosetScalarsSuccessReturn { samples })`.
//! - `BRANCH-COSET-SCALARS-WIDE-REJECTION-SUCCESS`: Condition: batch count and framing inputs are valid, `params.width.uses_direct_cdf()` is `false` (`8 < σ <= 2^{45}`), and every shifted draw fits within `(-i64::MAX)..=i64::MAX`.
//!   Decision: decomposes each `RationalCosetCenter` in constant time, executes `WIDE_REJECTION_TRIAL_BUDGET` (`104`) oblivious `320`-bucket power-of-two grid trials per coordinate against the `f`-independent envelope `d_min(q)`, adds `floor_center` via checked `i128` and `i64::try_from`, scrubs XOF buffers, and wraps the batch in `CosetScalarSamples`.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`, `CosetScalarSamples::try_new`.
//!   Outcome: returns `Ok(SampleCosetScalarsSuccessReturn { samples })`.
//! - `BRANCH-COSET-SCALAR-DELEGATION-FAILURE`: Condition: `sample_coset_scalar` delegates over `std::slice::from_ref(payload.coset_center)` and fails on seed/tag/context bounds or `CosetSampleOverflow { index: 0 }`.
//!   Decision: surfaces the underlying `DiscreteGaussianError` intact after zeroizing temporary state.
//!   Dependency: `DiscreteGaussianEngine::sample_coset_scalars`.
//!   Outcome: returns `Err(DiscreteGaussianError)` unchanged.
//! - `BRANCH-COSET-SCALAR-SUCCESS`: Condition: framing inputs are valid and the shifted 1D coset draw fits in `(-i64::MAX)..=i64::MAX`.
//!   Decision: extracts the single sampled integer into zeroize-on-drop `CosetScalarSample` and scrubs temporary batch state.
//!   Dependency: `DiscreteGaussianEngine::sample_coset_scalars`, `CosetScalarSample::try_new`.
//!   Outcome: returns `Ok(SampleCosetScalarSuccessReturn { sample })`.
//! - `BRANCH-COSET-POLY-CENTER-COUNT-MISMATCH`: Condition: `payload.coset_centers.len() != params.degree.degree()`.
//!   Decision: polynomial arity guard refuses mismatched coset-center slice length ahead of seed/tag checks and sponge initialization.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(DiscreteGaussianError::CosetCenterCountMismatch { expected_count: params.degree.degree(), actual_count: payload.coset_centers.len() })`.
//! - `BRANCH-COSET-POLY-DELEGATION-FAILURE`: Condition: `payload.coset_centers.len() == params.degree.degree()`, and `sample_coset_scalars` fails on seed/tag/context bounds or `CosetSampleOverflow`.
//!   Decision: surfaces the `DiscreteGaussianError` unchanged after zeroizing working state.
//!   Dependency: `DiscreteGaussianEngine::sample_coset_scalars`.
//!   Outcome: returns `Err(DiscreteGaussianError)` unchanged.
//! - `BRANCH-COSET-POLY-SUCCESS`: Condition: `payload.coset_centers.len() == params.degree.degree()`, framing inputs are valid, and every shifted coset coefficient fits within `(-i64::MAX)..=i64::MAX`.
//!   Decision: samples `d` constant-time 1D coset integers `r_i ∼ D_{Z, σ, c_i}` (`R09`) and moves them into zeroize-on-drop `SignedPolynomial`, scrubbing intermediate buffers.
//!   Dependency: `DiscreteGaussianEngine::sample_coset_scalars`, `SignedPolynomial::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SampleCosetPolynomialSuccessReturn { polynomial })`.
//!
//! Branches (`DiscreteGaussianEngine::sample_cbd2_polynomial` and `sample_cbd2_vector`):
//! - `BRANCH-CBD2-POLY-INPUT-BOUNDS-REFUSAL`: Condition: `payload.seed` byte length falls outside `32..=1024`, `payload.domain_tag` is empty or `> 256` bytes, or `payload.transcript_context` exceeds `65_536` bytes.
//!   Decision: checks seed byte length, non-empty/bounded `domain_tag`, and bounded `transcript_context` in order and refuses invalid framing inputs without exposing secret bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(DiscreteGaussianError)` (`SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-CBD2-POLY-SUCCESS`: Condition: seed, `domain_tag`, and `transcript_context` lengths are valid.
//!   Decision: absorbs the `CenteredBinomialEta2` `SHAKE256` frame, squeezes `d / 2` bytes (`4` bits per coefficient), evaluates `(a_0 + a_1) - (b_0 + b_1) ∈ [-2, 2]` in constant time with zero rejection, scrubs the XOF byte buffer via `zeroize::Zeroize`, and constructs `SignedPolynomial`.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `zeroize::Zeroize::zeroize`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SampleCbd2PolynomialSuccessReturn { polynomial })`.
//! - `BRANCH-CBD2-VECTOR-DIMENSION-OUT-OF-BOUNDS`: Condition: `params.polynomial_count == 0` or `params.polynomial_count > MAX_MODULE_DIMENSION` (`256`).
//!   Decision: module dimension guard refuses empty or over-limit vector arity ahead of seed/tag checks and sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::ModuleDimensionOutOfBounds { min_dimension: 1, max_dimension: MAX_MODULE_DIMENSION, actual_dimension: params.polynomial_count })`.
//! - `BRANCH-CBD2-VECTOR-DELEGATION-FAILURE`: Condition: `params.polynomial_count` lies within `1..=MAX_MODULE_DIMENSION`, and seed byte length, `domain_tag`, or `transcript_context` fails validation.
//!   Decision: surfaces the underlying input-bound `DiscreteGaussianError` unchanged before emitting any polynomial.
//!   Dependency: `DiscreteGaussianEngine::sample_cbd2_polynomial`.
//!   Outcome: returns `Err(DiscreteGaussianError)` unchanged.
//! - `BRANCH-CBD2-VECTOR-SUCCESS`: Condition: `params.polynomial_count` lies within `1..=MAX_MODULE_DIMENSION` and framing inputs are valid.
//!   Decision: samples `params.polynomial_count` independent zeroize-on-drop `CBD_2` `SignedPolynomial` elements with distinct per-polynomial index framing across `0..params.polynomial_count`.
//!   Dependency: `DiscreteGaussianEngine::sample_cbd2_polynomial`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SampleCbd2VectorSuccessReturn { polynomials })`.
//!
//! Branches (`DiscreteGaussianEngine::sample_uniform_ternary_polynomial`, `sample_uniform_ternary_vector`, `sample_fixed_weight_ternary_polynomial`, and `sample_fixed_weight_ternary_vector`):
//! - `BRANCH-UNIFORM-TERNARY-POLY-INPUT-BOUNDS-REFUSAL`: Condition: `payload.seed` byte length falls outside `32..=1024`, `payload.domain_tag` is empty or `> 256` bytes, or `payload.transcript_context` exceeds `65_536` bytes.
//!   Decision: checks seed byte length, non-empty/bounded `domain_tag`, and bounded `transcript_context` in order and refuses invalid framing inputs without exposing secret bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(DiscreteGaussianError)` (`SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-UNIFORM-TERNARY-POLY-SUCCESS`: Condition: seed, `domain_tag`, and `transcript_context` lengths are valid.
//!   Decision: absorbs the `UniformTernary` `SHAKE256` frame, squeezes `32` bytes (`256` bits) per coefficient, compares each `4`-limb `u64` word in constant time against `⌊2^{256}/3⌋` (`0x5555…5555`) and `⌊2·2^{256}/3⌋` (`0xAAAA…AAAA`) via `subtle::ConditionallySelectable` to select `-1`, `0`, or `1` with `< 2^{-256}` bias and zero rejection, scrubs XOF buffers, and constructs `SignedPolynomial`.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SampleUniformTernaryPolynomialSuccessReturn { polynomial })`.
//! - `BRANCH-UNIFORM-TERNARY-VECTOR-DIMENSION-OUT-OF-BOUNDS`: Condition: `params.polynomial_count == 0` or `params.polynomial_count > MAX_MODULE_DIMENSION` (`256`).
//!   Decision: module dimension guard refuses empty or over-limit vector arity ahead of seed/tag checks and sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::ModuleDimensionOutOfBounds { min_dimension: 1, max_dimension: MAX_MODULE_DIMENSION, actual_dimension: params.polynomial_count })`.
//! - `BRANCH-UNIFORM-TERNARY-VECTOR-DELEGATION-FAILURE`: Condition: `params.polynomial_count` lies within `1..=MAX_MODULE_DIMENSION`, and seed byte length, `domain_tag`, or `transcript_context` fails validation.
//!   Decision: surfaces the underlying input-bound `DiscreteGaussianError` unchanged.
//!   Dependency: `DiscreteGaussianEngine::sample_uniform_ternary_polynomial`.
//!   Outcome: returns `Err(DiscreteGaussianError)` unchanged.
//! - `BRANCH-UNIFORM-TERNARY-VECTOR-SUCCESS`: Condition: `params.polynomial_count` lies within `1..=MAX_MODULE_DIMENSION` and framing inputs are valid.
//!   Decision: samples `params.polynomial_count` independent uniform ternary `SignedPolynomial` elements with distinct per-polynomial index framing across `0..params.polynomial_count`.
//!   Dependency: `DiscreteGaussianEngine::sample_uniform_ternary_polynomial`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SampleUniformTernaryVectorSuccessReturn { polynomials })`.
//! - `BRANCH-FIXED-WEIGHT-TERNARY-WEIGHT-EXCEEDS-DEGREE`: Condition: `params.ternary_weight > params.degree.degree()`.
//!   Decision: Hamming-weight guard refuses impossible ternary weight `> d` ahead of seed/tag checks and sponge initialization.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(DiscreteGaussianError::TernaryWeightExceedsDegree { degree: params.degree, max_weight: params.degree.degree(), actual_weight: params.ternary_weight })`.
//! - `BRANCH-FIXED-WEIGHT-TERNARY-POLY-INPUT-BOUNDS-REFUSAL`: Condition: `params.ternary_weight <= params.degree.degree()`, and `payload.seed` byte length falls outside `32..=1024`, `payload.domain_tag` is empty or `> 256` bytes, or `payload.transcript_context` exceeds `65_536` bytes.
//!   Decision: checks seed byte length, non-empty/bounded `domain_tag`, and bounded `transcript_context` in order and refuses invalid framing inputs without exposing secret bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(DiscreteGaussianError)` (`SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-FIXED-WEIGHT-TERNARY-POLY-SUCCESS`: Condition: `params.ternary_weight <= params.degree.degree()` and framing inputs are valid.
//!   Decision: absorbs the `FixedWeightTernary` `SHAKE256` frame, populates `params.ternary_weight` uniform `±1` signs followed by `d - params.ternary_weight` zeros, permutes `i = (d - 1)..=1` via `256`-bit unbiased index multiplication and full-prefix `subtle::ConditionallySelectable::conditional_swap` scans with zero secret-indexed memory writes, scrubs XOF buffers, and constructs `SignedPolynomial` of exact `L1` weight `params.ternary_weight`.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SampleFixedWeightTernaryPolynomialSuccessReturn { polynomial })`.
//! - `BRANCH-FIXED-WEIGHT-TERNARY-VECTOR-DIMENSION-OUT-OF-BOUNDS`: Condition: `params.polynomial_count == 0` or `params.polynomial_count > MAX_MODULE_DIMENSION` (`256`).
//!   Decision: module dimension guard refuses empty or over-limit vector arity ahead of weight and seed/tag checks.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscreteGaussianError::ModuleDimensionOutOfBounds { min_dimension: 1, max_dimension: MAX_MODULE_DIMENSION, actual_dimension: params.polynomial_count })`.
//! - `BRANCH-FIXED-WEIGHT-TERNARY-VECTOR-DELEGATION-FAILURE`: Condition: `params.polynomial_count` lies within `1..=MAX_MODULE_DIMENSION`, and `params.ternary_weight > params.degree.degree()` or framing validation fails.
//!   Decision: surfaces `TernaryWeightExceedsDegree` or the framing `DiscreteGaussianError` unchanged before emitting any polynomial.
//!   Dependency: `DiscreteGaussianEngine::sample_fixed_weight_ternary_polynomial`.
//!   Outcome: returns `Err(DiscreteGaussianError)` unchanged.
//! - `BRANCH-FIXED-WEIGHT-TERNARY-VECTOR-SUCCESS`: Condition: `params.polynomial_count` lies within `1..=MAX_MODULE_DIMENSION`, `params.ternary_weight <= params.degree.degree()`, and framing inputs are valid.
//!   Decision: samples `params.polynomial_count` independent fixed-weight ternary `SignedPolynomial` elements (`E94` Planted-Bézout `d̃` and `f, g`) with distinct per-polynomial index framing across `0..params.polynomial_count`.
//!   Dependency: `DiscreteGaussianEngine::sample_fixed_weight_ternary_polynomial`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SampleFixedWeightTernaryVectorSuccessReturn { polynomials })`.
//!
//! Branches (`run_discrete_gaussian_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `C: IDiscreteGaussianCapability` violates any `DiscreteGaussianConformanceCheck` law (`DeterministicReplayAndDomainSeparation`, `DirectCdfGaussianMomentsAndTailBounds`, `WideRejectionGaussianMomentsAndTailBounds`, `IntegerCosetTranslationInvarianceAndMemorylessReissue`, `CenteredBinomialEta2DistributionAndBounds`, `UniformAndFixedWeightTernaryLaws`, or `InputBoundsAndZeroizingSecretSafety`) across persisted regression cases, boundary extremes, or deterministic `SHAKE256`-seeded samples over `CyclotomicDegree::Primary256` and `CyclotomicDegree::Subring128`.
//!   Decision: conformance runner halts at the violated law and records the offending check, distribution kind, width/degree parameters, and sample index in `DiscreteGaussianConformanceError`.
//!   Dependency: `IDiscreteGaussianCapability` methods, `build_secret_wrapper`, `build_seeded_rational_coset_centers`.
//!   Outcome: returns `Err(DiscreteGaussianConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `C: IDiscreteGaussianCapability` satisfies all `7` `DiscreteGaussianConformanceCheck` laws across persisted regression cases, boundary extremes, and deterministic `SHAKE256`-seeded samples over `Primary256` and `Subring128`.
//!   Decision: all replay, domain-separation, direct-CDF, wide-rejection, 1D integer coset (`R09`), `CBD_2`, uniform/fixed-weight ternary (`E94`), and secret-free refusal/zeroization checks (`CR-07`, `CR-08`, `E93`, `E94`) complete without discrepancy.
//!   Dependency: `IDiscreteGaussianCapability` methods, `build_secret_wrapper`, `build_seeded_rational_coset_centers`.
//!   Outcome: returns `Ok(DiscreteGaussianConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `DiscreteDistributionKind` and `#[cfg(any(test, feature = "test-support"))]` `DiscreteGaussianConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `DiscreteDistributionKind` or `DiscreteGaussianConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `tag` on `DiscreteDistributionKind`) order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod capability_impl;
mod descriptors;
mod error_fmt;
mod fixed_point_ct;
mod gaussian_samplers;
mod interface;
mod interface_error;
mod interface_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_short_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_ternary;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cbd_ternary_and_conformance;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_coset;
#[cfg(test)]
mod test_gaussian_and_coset;
#[cfg(test)]
mod test_secret_containers_and_errors;
mod transcript_framing;

pub use self::interface::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, C12_CAPSULE_X0_STD_DENOMINATOR,
    C12_CAPSULE_X0_STD_NUMERATOR, C12_REISSUE_HALF_STD_DENOMINATOR, C12_REISSUE_HALF_STD_NUMERATOR,
    C12_SALE_STD_DENOMINATOR, C12_SALE_STD_NUMERATOR, C12_TRAPDOOR_STD_DENOMINATOR,
    C12_TRAPDOOR_STD_NUMERATOR, CBD2_ABS_BOUND, CosetScalarSample,
    CosetScalarSampleConstructorParams, CosetScalarSampleTryNewReturn, CosetScalarSamples,
    CosetScalarSamplesConstructorParams, CosetScalarSamplesTryNewReturn, DIRECT_CDF_MAX_STD_DEV,
    DiscreteDistributionKind, DiscreteDistributionKindTryFromNameReturn, DiscreteGaussianError,
    GAUSSIAN_TAILCUT_MULTIPLIER, GaussianWidth, GaussianWidthConstructorParams,
    GaussianWidthTryNewReturn, MAX_BATCH_SCALAR_COUNT, MAX_COSET_CENTER_DENOMINATOR,
    MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_GAUSSIAN_STD_DEV, MAX_GAUSSIAN_WIDTH_DENOMINATOR,
    MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, MIN_DOMAIN_TAG_BYTE_LENGTH,
    MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR, MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
    MIN_SAMPLER_SEED_BYTE_LENGTH, RationalCosetCenter, RationalCosetCenterConstructorParams,
    RationalCosetCenterTryNewReturn, TERNARY_ABS_BOUND, WIDE_REJECTION_TRIAL_BUDGET,
};
pub use self::interface_ops::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams, IDiscreteGaussianCapability,
    SampleCbd2PolynomialParams, SampleCbd2PolynomialPayload, SampleCbd2PolynomialReturn,
    SampleCbd2PolynomialSuccessReturn, SampleCbd2VectorParams, SampleCbd2VectorPayload,
    SampleCbd2VectorReturn, SampleCbd2VectorSuccessReturn, SampleCosetPolynomialParams,
    SampleCosetPolynomialPayload, SampleCosetPolynomialReturn, SampleCosetPolynomialSuccessReturn,
    SampleCosetScalarParams, SampleCosetScalarPayload, SampleCosetScalarReturn,
    SampleCosetScalarSuccessReturn, SampleCosetScalarsParams, SampleCosetScalarsPayload,
    SampleCosetScalarsReturn, SampleCosetScalarsSuccessReturn,
    SampleFixedWeightTernaryPolynomialParams, SampleFixedWeightTernaryPolynomialPayload,
    SampleFixedWeightTernaryPolynomialReturn, SampleFixedWeightTernaryPolynomialSuccessReturn,
    SampleFixedWeightTernaryVectorParams, SampleFixedWeightTernaryVectorPayload,
    SampleFixedWeightTernaryVectorReturn, SampleFixedWeightTernaryVectorSuccessReturn,
    SampleGaussianPolynomialParams, SampleGaussianPolynomialPayload,
    SampleGaussianPolynomialReturn, SampleGaussianPolynomialSuccessReturn,
    SampleGaussianVectorParams, SampleGaussianVectorPayload, SampleGaussianVectorReturn,
    SampleGaussianVectorSuccessReturn, SampleUniformTernaryPolynomialParams,
    SampleUniformTernaryPolynomialPayload, SampleUniformTernaryPolynomialReturn,
    SampleUniformTernaryPolynomialSuccessReturn, SampleUniformTernaryVectorParams,
    SampleUniformTernaryVectorPayload, SampleUniformTernaryVectorReturn,
    SampleUniformTernaryVectorSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CosetScalarSampleConstructorParamsOverrides, CosetScalarSamplesConstructorParamsOverrides,
    DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED, DEFAULT_SAMPLER_DOMAIN_TAG,
    DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT, DiscreteGaussianEngineConstructorParamsOverrides,
    GaussianWidthConstructorParamsOverrides, RationalCosetCenterConstructorParamsOverrides,
    SeededRationalCosetCentersParams, SeededRationalCosetCentersParamsOverrides,
    build_coset_scalar_sample, build_coset_scalar_sample_constructor_params,
    build_coset_scalar_samples, build_coset_scalar_samples_constructor_params,
    build_discrete_gaussian_engine, build_discrete_gaussian_engine_constructor_params,
    build_gaussian_width, build_gaussian_width_constructor_params, build_rational_coset_center,
    build_rational_coset_center_constructor_params, build_seeded_rational_coset_centers,
    build_seeded_rational_coset_centers_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    DiscreteGaussianConformanceCheck, DiscreteGaussianConformanceDeps,
    DiscreteGaussianConformanceDepsOverrides, DiscreteGaussianConformanceError,
    DiscreteGaussianConformanceParams, DiscreteGaussianConformanceParamsOverrides,
    DiscreteGaussianConformancePayload, DiscreteGaussianConformancePayloadOverrides,
    DiscreteGaussianConformanceRegressionCase, DiscreteGaussianConformanceRegressionCaseOverrides,
    DiscreteGaussianConformanceReturn, DiscreteGaussianConformanceSuccessReturn,
    DiscreteGaussianConformanceSuccessReturnOverrides, build_discrete_gaussian_conformance_deps,
    build_discrete_gaussian_conformance_params, build_discrete_gaussian_conformance_payload,
    build_discrete_gaussian_conformance_regression_case,
    build_discrete_gaussian_conformance_success_return, run_discrete_gaussian_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_ops::{
    SampleCosetPolynomialParamsOverrides, SampleCosetPolynomialPayloadOverrides,
    SampleCosetPolynomialSuccessReturnOverrides, SampleCosetScalarParamsOverrides,
    SampleCosetScalarPayloadOverrides, SampleCosetScalarSuccessReturnOverrides,
    SampleCosetScalarsParamsOverrides, SampleCosetScalarsPayloadOverrides,
    SampleCosetScalarsSuccessReturnOverrides, SampleGaussianPolynomialParamsOverrides,
    SampleGaussianPolynomialPayloadOverrides, SampleGaussianPolynomialSuccessReturnOverrides,
    SampleGaussianVectorParamsOverrides, SampleGaussianVectorPayloadOverrides,
    SampleGaussianVectorSuccessReturnOverrides, build_sample_coset_polynomial_params,
    build_sample_coset_polynomial_payload, build_sample_coset_polynomial_success_return,
    build_sample_coset_scalar_params, build_sample_coset_scalar_payload,
    build_sample_coset_scalar_success_return, build_sample_coset_scalars_params,
    build_sample_coset_scalars_payload, build_sample_coset_scalars_success_return,
    build_sample_gaussian_polynomial_params, build_sample_gaussian_polynomial_payload,
    build_sample_gaussian_polynomial_success_return, build_sample_gaussian_vector_params,
    build_sample_gaussian_vector_payload, build_sample_gaussian_vector_success_return,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_ternary::{
    SampleCbd2PolynomialParamsOverrides, SampleCbd2PolynomialPayloadOverrides,
    SampleCbd2PolynomialSuccessReturnOverrides, SampleCbd2VectorParamsOverrides,
    SampleCbd2VectorPayloadOverrides, SampleCbd2VectorSuccessReturnOverrides,
    SampleFixedWeightTernaryPolynomialParamsOverrides,
    SampleFixedWeightTernaryPolynomialPayloadOverrides,
    SampleFixedWeightTernaryPolynomialSuccessReturnOverrides,
    SampleFixedWeightTernaryVectorParamsOverrides, SampleFixedWeightTernaryVectorPayloadOverrides,
    SampleFixedWeightTernaryVectorSuccessReturnOverrides,
    SampleUniformTernaryPolynomialParamsOverrides, SampleUniformTernaryPolynomialPayloadOverrides,
    SampleUniformTernaryPolynomialSuccessReturnOverrides,
    SampleUniformTernaryVectorParamsOverrides, SampleUniformTernaryVectorPayloadOverrides,
    SampleUniformTernaryVectorSuccessReturnOverrides, build_sample_cbd2_polynomial_params,
    build_sample_cbd2_polynomial_payload, build_sample_cbd2_polynomial_success_return,
    build_sample_cbd2_vector_params, build_sample_cbd2_vector_payload,
    build_sample_cbd2_vector_success_return, build_sample_fixed_weight_ternary_polynomial_params,
    build_sample_fixed_weight_ternary_polynomial_payload,
    build_sample_fixed_weight_ternary_polynomial_success_return,
    build_sample_fixed_weight_ternary_vector_params,
    build_sample_fixed_weight_ternary_vector_payload,
    build_sample_fixed_weight_ternary_vector_success_return,
    build_sample_uniform_ternary_polynomial_params,
    build_sample_uniform_ternary_polynomial_payload,
    build_sample_uniform_ternary_polynomial_success_return,
    build_sample_uniform_ternary_vector_params, build_sample_uniform_ternary_vector_payload,
    build_sample_uniform_ternary_vector_success_return,
};
