//! Parameter, payload, return types, stateless [`DiscreteGaussianEngine`], and cohesive [`IDiscreteGaussianCapability`]
//! trait for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

use super::interface::{
    CosetScalarSample, CosetScalarSamples, DiscreteGaussianError, GaussianWidth,
    RationalCosetCenter,
};

/// Typed constructor parameters for [`DiscreteGaussianEngine::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DiscreteGaussianEngineConstructorParams;

/// Stateless deterministic `SHAKE256`-seeded constant-time [`IDiscreteGaussianCapability`] implementation.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CR-08, E93, E94, BRANCH-ENGINE-NEW, BRANCH-GAUSSIAN-POLY-DIRECT-CDF-SUCCESS, BRANCH-FIXED-WEIGHT-TERNARY-POLY-SUCCESS
/// // Contract: DiscreteGaussianEngine samples deterministic bounded Gaussian and exact fixed-weight ternary polynomials from a SecretWrapper seed.
/// // Arrange: 32-byte HolderSeed SecretWrapper, GaussianWidth 3/2 (1.5), and Subring128 degree with ternary weight 8.
/// // Act: sample a direct-CDF Gaussian polynomial twice and an E94 weight-8 ternary polynomial once.
/// // Assert: repeated Gaussian draws match bit-for-bit within tailcut 30 and the ternary polynomial has exact L1 weight 8 in {-1, 0, 1}.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use lattice_capability::discrete_gaussian::{
///     BEZOUT_D_TILDE_TERNARY_WEIGHT, C12_TRAPDOOR_STD_DENOMINATOR,
///     C12_TRAPDOOR_STD_NUMERATOR, DiscreteGaussianEngine,
///     DiscreteGaussianEngineConstructorParams, DiscreteGaussianError, GaussianWidth,
///     GaussianWidthConstructorParams, IDiscreteGaussianCapability,
///     SampleFixedWeightTernaryPolynomialParams, SampleFixedWeightTernaryPolynomialPayload,
///     SampleGaussianPolynomialParams, SampleGaussianPolynomialPayload,
/// };
/// use lattice_capability::ntt_ring::CyclotomicDegree;
///
/// // Arrange
/// let seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed { declared_byte_length: 32 },
///     secret_bytes: vec![0x42_u8; 32],
/// }).expect("32-byte HolderSeed valid");
/// let width = GaussianWidth::try_new(GaussianWidthConstructorParams {
///     numerator: C12_TRAPDOOR_STD_NUMERATOR,
///     denominator: C12_TRAPDOOR_STD_DENOMINATOR,
/// })?;
/// let engine = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
///
/// // Act
/// let first = engine.sample_gaussian_polynomial(
///     SampleGaussianPolynomialParams {
///         degree: CyclotomicDegree::Subring128,
///         width,
///         stream_counter: 0,
///     },
///     SampleGaussianPolynomialPayload {
///         seed: &seed,
///         domain_tag: b"c12-mp.trapdoor.r0",
///         transcript_context: b"doc-ctx",
///     },
/// )?.polynomial;
/// let replay = engine.sample_gaussian_polynomial(
///     SampleGaussianPolynomialParams {
///         degree: CyclotomicDegree::Subring128,
///         width,
///         stream_counter: 0,
///     },
///     SampleGaussianPolynomialPayload {
///         seed: &seed,
///         domain_tag: b"c12-mp.trapdoor.r0",
///         transcript_context: b"doc-ctx",
///     },
/// )?.polynomial;
/// let ternary = engine.sample_fixed_weight_ternary_polynomial(
///     SampleFixedWeightTernaryPolynomialParams {
///         degree: CyclotomicDegree::Subring128,
///         ternary_weight: BEZOUT_D_TILDE_TERNARY_WEIGHT,
///         stream_counter: 1,
///     },
///     SampleFixedWeightTernaryPolynomialPayload {
///         seed: &seed,
///         domain_tag: b"e94.bezout.d_tilde",
///         transcript_context: b"doc-ctx",
///     },
/// )?.polynomial;
///
/// // Assert
/// assert_eq!(first, replay);
/// assert!(first.coefficients().iter().all(|c| c.unsigned_abs() <= width.tailcut_abs_bound()));
/// assert!(ternary.coefficients().iter().all(|c| c.unsigned_abs() <= 1));
/// let l1_weight: u64 = ternary.coefficients().iter().map(|c| c.unsigned_abs()).sum();
/// assert_eq!(l1_weight, 8);
/// # Ok::<(), DiscreteGaussianError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscreteGaussianEngine {
    /// Private unit field enforcing construction through [`DiscreteGaussianEngine::new`].
    pub(super) _private: (),
}

/// Parameters slot for [`IDiscreteGaussianCapability::sample_gaussian_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleGaussianPolynomialParams {
    /// Target cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
    /// Validated rational Gaussian standard deviation `σ = numerator / denominator`.
    pub width: GaussianWidth,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_gaussian_polynomial`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleGaussianPolynomialPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_gaussian_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleGaussianPolynomialSuccessReturn {
    /// Sampled zeroize-on-drop signed polynomial `z ∼ D_{Z^d, σ, 0}`.
    pub polynomial: SignedPolynomial,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_gaussian_polynomial`].
pub type SampleGaussianPolynomialReturn =
    Result<SampleGaussianPolynomialSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_gaussian_vector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleGaussianVectorParams {
    /// Target cyclotomic degree `d ∈ {256, 128}` of each polynomial.
    pub degree: CyclotomicDegree,
    /// Validated rational Gaussian standard deviation `σ = numerator / denominator`.
    pub width: GaussianWidth,
    /// Number of polynomials to sample (`1..=MAX_MODULE_DIMENSION`).
    pub polynomial_count: usize,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_gaussian_vector`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleGaussianVectorPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_gaussian_vector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleGaussianVectorSuccessReturn {
    /// Sampled vector of `polynomial_count` independent zeroize-on-drop signed polynomials.
    pub polynomials: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_gaussian_vector`].
pub type SampleGaussianVectorReturn =
    Result<SampleGaussianVectorSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_coset_scalar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleCosetScalarParams {
    /// Validated rational Gaussian standard deviation `σ = numerator / denominator`.
    pub width: GaussianWidth,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_coset_scalar`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleCosetScalarPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
    /// Borrowed 1D rational coset center `c = numerator / denominator`.
    pub coset_center: &'a RationalCosetCenter,
}

/// Success return value of [`IDiscreteGaussianCapability::sample_coset_scalar`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct SampleCosetScalarSuccessReturn {
    /// Sampled zeroize-on-drop 1D coset integer `z ∼ D_{Z, σ, c}`.
    pub sample: CosetScalarSample,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_coset_scalar`].
pub type SampleCosetScalarReturn = Result<SampleCosetScalarSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_coset_scalars`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleCosetScalarsParams {
    /// Validated rational Gaussian standard deviation `σ = numerator / denominator`.
    pub width: GaussianWidth,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_coset_scalars`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleCosetScalarsPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
    /// Non-empty slice of `1..=MAX_BATCH_SCALAR_COUNT` 1D rational coset centers.
    pub coset_centers: &'a [RationalCosetCenter],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_coset_scalars`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct SampleCosetScalarsSuccessReturn {
    /// Zeroize-on-drop batch of sampled 1D coset integers `z_i ∼ D_{Z, σ, c_i}`.
    pub samples: CosetScalarSamples,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_coset_scalars`].
pub type SampleCosetScalarsReturn = Result<SampleCosetScalarsSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_coset_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleCosetPolynomialParams {
    /// Target cyclotomic degree `d ∈ {256, 128}` matching `coset_centers.len()`.
    pub degree: CyclotomicDegree,
    /// Validated rational Gaussian standard deviation `σ = numerator / denominator`.
    pub width: GaussianWidth,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_coset_polynomial`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleCosetPolynomialPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
    /// Slice of `degree.degree()` 1D rational coset centers `c_i`.
    pub coset_centers: &'a [RationalCosetCenter],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_coset_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleCosetPolynomialSuccessReturn {
    /// Zeroize-on-drop signed polynomial with coefficients `r_i ∼ D_{Z, σ, c_i}`.
    pub polynomial: SignedPolynomial,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_coset_polynomial`].
pub type SampleCosetPolynomialReturn =
    Result<SampleCosetPolynomialSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_cbd2_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleCbd2PolynomialParams {
    /// Target cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_cbd2_polynomial`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleCbd2PolynomialPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_cbd2_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleCbd2PolynomialSuccessReturn {
    /// Sampled zeroize-on-drop `CBD_2` polynomial with coefficients in `[-2, 2]` (`σ = 1`).
    pub polynomial: SignedPolynomial,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_cbd2_polynomial`].
pub type SampleCbd2PolynomialReturn =
    Result<SampleCbd2PolynomialSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_cbd2_vector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleCbd2VectorParams {
    /// Target cyclotomic degree `d ∈ {256, 128}` of each polynomial.
    pub degree: CyclotomicDegree,
    /// Number of `CBD_2` polynomials to sample (`1..=MAX_MODULE_DIMENSION`).
    pub polynomial_count: usize,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_cbd2_vector`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleCbd2VectorPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_cbd2_vector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleCbd2VectorSuccessReturn {
    /// Sampled vector of `polynomial_count` independent zeroize-on-drop `CBD_2` polynomials.
    pub polynomials: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_cbd2_vector`].
pub type SampleCbd2VectorReturn = Result<SampleCbd2VectorSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_uniform_ternary_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleUniformTernaryPolynomialParams {
    /// Target cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_uniform_ternary_polynomial`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleUniformTernaryPolynomialPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_uniform_ternary_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleUniformTernaryPolynomialSuccessReturn {
    /// Sampled zeroize-on-drop uniform ternary polynomial in `{-1, 0, 1}^d`.
    pub polynomial: SignedPolynomial,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_uniform_ternary_polynomial`].
pub type SampleUniformTernaryPolynomialReturn =
    Result<SampleUniformTernaryPolynomialSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_uniform_ternary_vector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleUniformTernaryVectorParams {
    /// Target cyclotomic degree `d ∈ {256, 128}` of each polynomial.
    pub degree: CyclotomicDegree,
    /// Number of uniform ternary polynomials to sample (`1..=MAX_MODULE_DIMENSION`).
    pub polynomial_count: usize,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_uniform_ternary_vector`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleUniformTernaryVectorPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_uniform_ternary_vector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleUniformTernaryVectorSuccessReturn {
    /// Sampled vector of `polynomial_count` independent zeroize-on-drop uniform ternary polynomials.
    pub polynomials: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_uniform_ternary_vector`].
pub type SampleUniformTernaryVectorReturn =
    Result<SampleUniformTernaryVectorSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_fixed_weight_ternary_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleFixedWeightTernaryPolynomialParams {
    /// Target cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
    /// Exact Hamming / `L1` weight `w` (`0..=degree.degree()`).
    pub ternary_weight: usize,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_fixed_weight_ternary_polynomial`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleFixedWeightTernaryPolynomialPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_fixed_weight_ternary_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleFixedWeightTernaryPolynomialSuccessReturn {
    /// Sampled zeroize-on-drop ternary polynomial in `{-1, 0, 1}^d` of exact `L1` weight `ternary_weight`.
    pub polynomial: SignedPolynomial,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_fixed_weight_ternary_polynomial`].
pub type SampleFixedWeightTernaryPolynomialReturn =
    Result<SampleFixedWeightTernaryPolynomialSuccessReturn, DiscreteGaussianError>;

/// Parameters slot for [`IDiscreteGaussianCapability::sample_fixed_weight_ternary_vector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleFixedWeightTernaryVectorParams {
    /// Target cyclotomic degree `d ∈ {256, 128}` of each polynomial.
    pub degree: CyclotomicDegree,
    /// Exact Hamming / `L1` weight `w` per polynomial (`0..=degree.degree()`).
    pub ternary_weight: usize,
    /// Number of fixed-weight ternary polynomials to sample (`1..=MAX_MODULE_DIMENSION`).
    pub polynomial_count: usize,
    /// Monotonic public stream counter domain-separating sequential calls.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IDiscreteGaussianCapability::sample_fixed_weight_ternary_vector`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleFixedWeightTernaryVectorPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`32..=1024` declared bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IDiscreteGaussianCapability::sample_fixed_weight_ternary_vector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleFixedWeightTernaryVectorSuccessReturn {
    /// Sampled vector of `polynomial_count` independent fixed-weight ternary polynomials.
    pub polynomials: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`IDiscreteGaussianCapability::sample_fixed_weight_ternary_vector`].
pub type SampleFixedWeightTernaryVectorReturn =
    Result<SampleFixedWeightTernaryVectorSuccessReturn, DiscreteGaussianError>;

/// Cohesive thread-safe algebraic-capability trait for deterministic `SHAKE256`-seeded constant-time discrete
/// Gaussian, 1D integer coset, centered binomial `CBD_2`, and uniform / fixed-weight ternary sampling.
pub trait IDiscreteGaussianCapability: Send + Sync {
    /// Samples a zero-centered discrete Gaussian polynomial `z ∼ D_{Z^d, σ, 0}`.
    fn sample_gaussian_polynomial(
        &self,
        params: SampleGaussianPolynomialParams,
        payload: SampleGaussianPolynomialPayload<'_>,
    ) -> SampleGaussianPolynomialReturn;

    /// Samples `params.polynomial_count` independent zero-centered discrete Gaussian polynomials.
    fn sample_gaussian_vector(
        &self,
        params: SampleGaussianVectorParams,
        payload: SampleGaussianVectorPayload<'_>,
    ) -> SampleGaussianVectorReturn;

    /// Samples a single 1D integer coset scalar `z ∼ D_{Z, σ, c}`.
    fn sample_coset_scalar(
        &self,
        params: SampleCosetScalarParams,
        payload: SampleCosetScalarPayload<'_>,
    ) -> SampleCosetScalarReturn;

    /// Samples a batch of `1..=MAX_BATCH_SCALAR_COUNT` 1D integer coset scalars `z_i ∼ D_{Z, σ, c_i}`.
    fn sample_coset_scalars(
        &self,
        params: SampleCosetScalarsParams,
        payload: SampleCosetScalarsPayload<'_>,
    ) -> SampleCosetScalarsReturn;

    /// Samples a `d`-coefficient polynomial with independent 1D coset coordinates `r_i ∼ D_{Z, σ, c_i}`.
    fn sample_coset_polynomial(
        &self,
        params: SampleCosetPolynomialParams,
        payload: SampleCosetPolynomialPayload<'_>,
    ) -> SampleCosetPolynomialReturn;

    /// Samples a centered binomial `CBD_2` polynomial in `[-2, 2]^d` (`σ = 1`).
    fn sample_cbd2_polynomial(
        &self,
        params: SampleCbd2PolynomialParams,
        payload: SampleCbd2PolynomialPayload<'_>,
    ) -> SampleCbd2PolynomialReturn;

    /// Samples `params.polynomial_count` independent centered binomial `CBD_2` polynomials.
    fn sample_cbd2_vector(
        &self,
        params: SampleCbd2VectorParams,
        payload: SampleCbd2VectorPayload<'_>,
    ) -> SampleCbd2VectorReturn;

    /// Samples a constant-time uniform ternary polynomial in `{-1, 0, 1}^d`.
    fn sample_uniform_ternary_polynomial(
        &self,
        params: SampleUniformTernaryPolynomialParams,
        payload: SampleUniformTernaryPolynomialPayload<'_>,
    ) -> SampleUniformTernaryPolynomialReturn;

    /// Samples `params.polynomial_count` independent constant-time uniform ternary polynomials.
    fn sample_uniform_ternary_vector(
        &self,
        params: SampleUniformTernaryVectorParams,
        payload: SampleUniformTernaryVectorPayload<'_>,
    ) -> SampleUniformTernaryVectorReturn;

    /// Samples a constant-time fixed-weight ternary polynomial in `{-1, 0, 1}^d` of exact `L1` weight `params.ternary_weight`.
    fn sample_fixed_weight_ternary_polynomial(
        &self,
        params: SampleFixedWeightTernaryPolynomialParams,
        payload: SampleFixedWeightTernaryPolynomialPayload<'_>,
    ) -> SampleFixedWeightTernaryPolynomialReturn;

    /// Samples `params.polynomial_count` independent constant-time fixed-weight ternary polynomials.
    fn sample_fixed_weight_ternary_vector(
        &self,
        params: SampleFixedWeightTernaryVectorParams,
        payload: SampleFixedWeightTernaryVectorPayload<'_>,
    ) -> SampleFixedWeightTernaryVectorReturn;
}
