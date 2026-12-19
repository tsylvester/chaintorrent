//! Public bounds, verified preset constants, closed distribution identifier, validated rational Gaussian width,
//! and zeroize-on-drop secret coset center and scalar sample value objects for [`super`].

pub use super::interface_error::DiscreteGaussianError;

/// Inclusive minimum byte length of a [`boundary_wrappers::secret_wrapper::SecretWrapper`] sampler seed (`32`).
pub const MIN_SAMPLER_SEED_BYTE_LENGTH: usize = 32;

/// Inclusive maximum byte length of a [`boundary_wrappers::secret_wrapper::SecretWrapper`] sampler seed (`1024`).
pub const MAX_SAMPLER_SEED_BYTE_LENGTH: usize = 1024;

/// Inclusive minimum byte length of a non-empty caller `domain_tag` (`1`).
pub const MIN_DOMAIN_TAG_BYTE_LENGTH: usize = 1;

/// Inclusive maximum byte length of a caller `domain_tag` (`256`).
pub const MAX_DOMAIN_TAG_BYTE_LENGTH: usize = 256;

/// Inclusive maximum byte length of public `transcript_context` absorbed into `SHAKE256` (`65_536`).
pub const MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH: usize = 65_536;

/// Inclusive maximum denominator for rational standard deviation [`GaussianWidth`] (`1_000_000_000`).
pub const MAX_GAUSSIAN_WIDTH_DENOMINATOR: u64 = 1_000_000_000;

/// Numerator of the minimum admitted rational standard deviation `1 / 16` (`1`).
pub const MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR: u64 = 1;

/// Denominator of the minimum admitted rational standard deviation `1 / 16` (`16`).
pub const MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR: u64 = 16;

/// Inclusive maximum rational standard deviation `σ = 2^{45}` (`35_184_372_088_832`).
pub const MAX_GAUSSIAN_STD_DEV: u64 = 1_u64 << 45;

/// Inclusive upper standard-deviation threshold `σ <= 8` selecting zero-rejection direct dynamic CDF inversion (`8`).
pub const DIRECT_CDF_MAX_STD_DEV: u64 = 8;

/// Tailcut multiplier `20` bounding discrete Gaussian support to `ceil(20 σ)` (`< 2^{-288}` tail mass).
pub const GAUSSIAN_TAILCUT_MULTIPLIER: u64 = 20;

/// Fixed constant-time oblivious trial count `104` for the `320`-bucket wide-rejection Gaussian sampler (`< 2^{-265}` exhaustion mass).
pub const WIDE_REJECTION_TRIAL_BUDGET: usize = 104;

/// Inclusive maximum `62`-bit denominator for [`RationalCosetCenter`] (`(1_u64 << 62) - 1 = 4_611_686_018_427_387_903`).
pub const MAX_COSET_CENTER_DENOMINATOR: u64 = (1_u64 << 62) - 1;

/// Inclusive maximum coordinate count for `sample_coset_scalars` and [`CosetScalarSamples`] (`65_536`).
pub const MAX_BATCH_SCALAR_COUNT: usize = 65_536;

/// Inclusive absolute coefficient bound `2` for centered binomial `CBD_2` (`[-2, 2]`, `σ = 1`).
pub const CBD2_ABS_BOUND: u64 = 2;

/// Inclusive absolute coefficient bound `1` for uniform and fixed-weight ternary polynomials (`{-1, 0, 1}`).
pub const TERNARY_ABS_BOUND: u64 = 1;

/// Verified `[MP12]` / `C12-MP` trapdoor sub-Gaussian standard-deviation numerator (`3`, `σ_{R0} = 3 / 2 = 1.5`).
pub const C12_TRAPDOOR_STD_NUMERATOR: u64 = 3;

/// Verified `[MP12]` / `C12-MP` trapdoor sub-Gaussian standard-deviation denominator (`2`, `σ_{R0} = 3 / 2 = 1.5`).
pub const C12_TRAPDOOR_STD_DENOMINATOR: u64 = 2;

/// Verified `C12-MP` `G_FO` capsule `x_0` standard-deviation numerator (`2`, `σ_{x0} = 2.0`).
pub const C12_CAPSULE_X0_STD_NUMERATOR: u64 = 2;

/// Verified `C12-MP` `G_FO` capsule `x_0` standard-deviation denominator (`1`, `σ_{x0} = 2.0`).
pub const C12_CAPSULE_X0_STD_DENOMINATOR: u64 = 1;

/// Verified `C12-MP` sale blindness standard-deviation numerator (`9`, `σ_sale = 9.0`).
pub const C12_SALE_STD_NUMERATOR: u64 = 9;

/// Verified `C12-MP` sale blindness standard-deviation denominator (`1`, `σ_sale = 9.0`).
pub const C12_SALE_STD_DENOMINATOR: u64 = 1;

/// Verified `C12-MP` 1D coset `reissue` half-width numerator (`9`, `σ_sale / 2 = 9 / 2 = 4.5`).
pub const C12_REISSUE_HALF_STD_NUMERATOR: u64 = 9;

/// Verified `C12-MP` 1D coset `reissue` half-width denominator (`2`, `σ_sale / 2 = 9 / 2 = 4.5`).
pub const C12_REISSUE_HALF_STD_DENOMINATOR: u64 = 2;

/// Verified `E94` Planted-Bézout `d̃` fixed-weight ternary Hamming weight (`8`).
pub const BEZOUT_D_TILDE_TERNARY_WEIGHT: usize = 8;

/// Verified `E94` Planted-Bézout `(f, g)` fixed-weight ternary Hamming weight (`32`).
pub const BEZOUT_FG_TERNARY_WEIGHT: usize = 32;

/// Closed identifier enumerating the `5` deterministic `SHAKE256`-seeded discrete lattice distributions.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CR-08, E93, E94, BRANCH-DIST-KIND-METADATA, BRANCH-DIST-KIND-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: DiscreteDistributionKind exposes canonical spellings, strictly ascending nonzero framing tags, and boundary admission.
/// // Arrange: DiscreteDistributionKind::ALL across all 5 closed variants.
/// // Act: inspect name and tag on ZeroCenteredGaussian and FixedWeightTernary and admit "integer_coset_gaussian".
/// // Assert: spellings and tags match ("zero_centered_gaussian", 1) and ("fixed_weight_ternary", 5), ALL ascends, and admission round-trips.
/// use lattice_capability::discrete_gaussian::DiscreteDistributionKind;
///
/// // Arrange
/// let all = DiscreteDistributionKind::ALL;
///
/// // Act
/// let first_meta = (all[0].name(), all[0].tag());
/// let last_meta = (all[4].name(), all[4].tag());
/// let admitted = DiscreteDistributionKind::try_from_name("integer_coset_gaussian");
///
/// // Assert
/// assert_eq!(first_meta, ("zero_centered_gaussian", 1_u8));
/// assert_eq!(last_meta, ("fixed_weight_ternary", 5_u8));
/// assert!(all.windows(2).all(|w| w[0] < w[1] && w[0].tag() < w[1].tag()));
/// assert_eq!(admitted, Ok(DiscreteDistributionKind::IntegerCosetGaussian));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscreteDistributionKind {
    /// Zero-centered discrete Gaussian `D_{Z^d, σ, 0}` (`"zero_centered_gaussian"`, tag `1`).
    ZeroCenteredGaussian,
    /// 1D integer coset discrete Gaussian `D_{Z, σ, c}` (`"integer_coset_gaussian"`, tag `2`).
    IntegerCosetGaussian,
    /// Centered binomial `CBD_2` (`[-2, 2]^d`, `σ = 1`, `"centered_binomial_eta2"`, tag `3`).
    CenteredBinomialEta2,
    /// Constant-time uniform ternary `{-1, 0, 1}^d` (`"uniform_ternary"`, tag `4`).
    UniformTernary,
    /// Constant-time fixed-weight ternary `‖f‖_1 = w` (`"fixed_weight_ternary"`, tag `5`).
    FixedWeightTernary,
}

impl DiscreteDistributionKind {
    /// Complete ordered array of all `5` closed [`DiscreteDistributionKind`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 5] = [
        Self::ZeroCenteredGaussian,
        Self::IntegerCosetGaussian,
        Self::CenteredBinomialEta2,
        Self::UniformTernary,
        Self::FixedWeightTernary,
    ];
}

/// Two-arm return type for [`DiscreteDistributionKind::try_from_name`] and `TryFrom<&str> for DiscreteDistributionKind`.
pub type DiscreteDistributionKindTryFromNameReturn =
    Result<DiscreteDistributionKind, DiscreteGaussianError>;

/// Typed constructor parameters for [`GaussianWidth::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GaussianWidthConstructorParams {
    /// Rational standard-deviation numerator (`σ = numerator / denominator`).
    pub numerator: u64,
    /// Rational standard-deviation denominator in `1..=MAX_GAUSSIAN_WIDTH_DENOMINATOR`.
    pub denominator: u64,
}

/// Two-arm return type for [`GaussianWidth::try_new`].
pub type GaussianWidthTryNewReturn = Result<GaussianWidth, DiscreteGaussianError>;

/// Validated `gcd`-canonicalized rational standard deviation `σ = numerator / denominator` in `[1/16, 2^{45}]`.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, E93, E94, BRANCH-WIDTH-VALID, BRANCH-WIDTH-REGIME-AND-TAILCUT
/// // Contract: GaussianWidth::try_new canonicalizes equal rationals by gcd and classifies direct-CDF vs wide-rejection regimes and tailcuts.
/// // Arrange: unreduced 9/6 (1.5, direct CDF) and 9/1 (9.0, wide rejection).
/// // Act: construct both GaussianWidth instances via GaussianWidth::try_new and query regime and tailcut_abs_bound.
/// // Assert: 9/6 canonicalizes to (3, 2) with uses_direct_cdf == true and tailcut 30; 9/1 has uses_direct_cdf == false and tailcut 180.
/// use lattice_capability::discrete_gaussian::{
///     DiscreteGaussianError, GaussianWidth, GaussianWidthConstructorParams,
/// };
///
/// // Arrange
/// let narrow_params = GaussianWidthConstructorParams { numerator: 9, denominator: 6 };
/// let wide_params = GaussianWidthConstructorParams { numerator: 9, denominator: 1 };
///
/// // Act
/// let narrow = GaussianWidth::try_new(narrow_params)?;
/// let wide = GaussianWidth::try_new(wide_params)?;
///
/// // Assert
/// assert_eq!((narrow.numerator(), narrow.denominator()), (3, 2));
/// assert!(narrow.uses_direct_cdf());
/// assert_eq!(narrow.tailcut_abs_bound(), 30);
/// assert!(!wide.uses_direct_cdf());
/// assert_eq!(wide.tailcut_abs_bound(), 180);
/// # Ok::<(), DiscreteGaussianError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GaussianWidth {
    /// Canonicalized reduced numerator (`gcd(numerator, denominator) == 1`).
    pub(super) numerator: u64,
    /// Canonicalized reduced denominator in `1..=MAX_GAUSSIAN_WIDTH_DENOMINATOR`.
    pub(super) denominator: u64,
}

/// Typed constructor parameters moving a secret rational coset numerator under [`RationalCosetCenter`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct RationalCosetCenterConstructorParams {
    /// Secret signed numerator `c = numerator / denominator` in `(-i128::MAX)..=i128::MAX`.
    pub numerator: i128,
    /// Non-secret positive denominator in `1..=MAX_COSET_CENTER_DENOMINATOR`.
    pub denominator: u64,
}

/// Two-arm return type for [`RationalCosetCenter::try_new`].
pub type RationalCosetCenterTryNewReturn = Result<RationalCosetCenter, DiscreteGaussianError>;

/// Zeroize-on-drop 1D rational coset center `c = numerator / denominator` redacting its secret numerator in diagnostics.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CR-08, E94, BRANCH-COSET-CENTER-VALID, BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2
/// // Contract: RationalCosetCenter::try_new admits valid secret numerators and renders only non-secret denominator in Debug and Display.
/// // Arrange: secret numerator -777_777 over non-secret denominator 2.
/// // Act: construct RationalCosetCenter and format with Debug and Display.
/// // Assert: getters return (-777_777, 2) while Debug and Display include denominator 2 and omit "-777777" and "777777".
/// use lattice_capability::discrete_gaussian::{
///     DiscreteGaussianError, RationalCosetCenter, RationalCosetCenterConstructorParams,
/// };
///
/// // Arrange
/// let params = RationalCosetCenterConstructorParams { numerator: -777_777, denominator: 2 };
///
/// // Act
/// let center = RationalCosetCenter::try_new(params)?;
/// let debug_text = format!("{center:?}");
/// let display_text = format!("{center}");
///
/// // Assert
/// assert_eq!((center.numerator(), center.denominator()), (-777_777, 2));
/// assert!(debug_text.contains('2') && !debug_text.contains("777777"));
/// assert!(display_text.contains('2') && !display_text.contains("777777"));
/// # Ok::<(), DiscreteGaussianError>(())
/// ```
#[derive(Clone)]
pub struct RationalCosetCenter {
    /// Private secret numerator in `(-i128::MAX)..=i128::MAX`, scrubbed via `zeroize::Zeroize` on `Drop`.
    pub(super) numerator: i128,
    /// Private non-secret denominator in `1..=MAX_COSET_CENTER_DENOMINATOR`.
    pub(super) denominator: u64,
}

/// Typed constructor parameters moving a single sampled secret coset scalar under [`CosetScalarSample`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct CosetScalarSampleConstructorParams {
    /// Sampled signed integer scalar in `(-i64::MAX)..=i64::MAX`.
    pub value: i64,
}

/// Two-arm return type for [`CosetScalarSample::try_new`].
pub type CosetScalarSampleTryNewReturn = Result<CosetScalarSample, DiscreteGaussianError>;

/// Zeroize-on-drop single 1D coset integer sample redacting its secret value in `Debug` and `Display`.
#[derive(Clone)]
pub struct CosetScalarSample {
    /// Private secret integer sample in `(-i64::MAX)..=i64::MAX`, scrubbed on `Drop`.
    pub(super) value: i64,
}

/// Typed constructor parameters moving a batch of sampled secret coset scalars under [`CosetScalarSamples`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct CosetScalarSamplesConstructorParams {
    /// Non-empty vector of `1..=MAX_BATCH_SCALAR_COUNT` signed integer samples in `(-i64::MAX)..=i64::MAX`.
    pub samples: Vec<i64>,
}

/// Two-arm return type for [`CosetScalarSamples::try_new`].
pub type CosetScalarSamplesTryNewReturn = Result<CosetScalarSamples, DiscreteGaussianError>;

/// Zeroize-on-drop batch of `1..=MAX_BATCH_SCALAR_COUNT` 1D coset integer samples redacting secret entries in diagnostics.
#[derive(Clone)]
pub struct CosetScalarSamples {
    /// Private heap-allocated secret integer samples in `(-i64::MAX)..=i64::MAX`, scrubbed in place on `Drop`.
    pub(super) samples: Vec<i64>,
}

/// Named difference-and-comparison outcome for [`super::fixed_point_ct::U384::wrapping_sub_with_borrow`].
pub(super) struct U384SubBorrow {
    /// Wrapping `384`-bit difference `self - rhs`.
    pub(super) difference: super::fixed_point_ct::U384,
    /// Constant-time `Choice` equal to `1` when `self >= rhs` (zero borrow).
    pub(super) is_ge: subtle::Choice,
}

/// Named quotient-and-remainder outcome for [`super::fixed_point_ct::ct_euclidean_div_i128`].
#[derive(zeroize::Zeroize)]
pub(super) struct CosetDivision {
    /// Signed integer floor `⌊numerator / denominator⌋`.
    pub(super) floor_center: i128,
    /// Non-negative remainder `numerator - floor_center * denominator` in `0..denominator`.
    pub(super) frac_num: u64,
}

/// Named integer-and-fraction outcome for [`super::fixed_point_ct::ct_rational_delta_q127`].
#[derive(zeroize::Zeroize)]
pub(super) struct RationalDeltaQ127 {
    /// Clamped integer part `⌊min(num / den, 96)⌋` in `0..=96`.
    pub(super) int_part: u64,
    /// Fixed-point fractional part in `Q0.127` (`0..2^{127}`).
    pub(super) frac_q127: u128,
}

/// Named difference-and-comparison outcome for `192`-bit range reduction in [`super::fixed_point_ct`].
pub(super) struct U192SubBorrow {
    /// Wrapping `192`-bit difference `lhs - rhs`.
    pub(super) difference: [u64; 3],
    /// Constant-time `Choice` equal to `1` when `lhs >= rhs` (zero borrow).
    pub(super) is_ge: subtle::Choice,
}
