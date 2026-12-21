//! Public bounds, verified preset constants, closed trapdoor distribution and hint-column identifiers, and
//! validated `[MP12]` gadget, parity-matrix, hint-bundle, zeroize-on-drop secret trapdoor, and move-only perturbation
//! value types for [`super`].

use crate::discrete_gaussian::GaussianWidth;
use crate::ntt_ring::{PrimeRingDescriptor, RingPolynomial, SignedPolynomial};

pub use super::interface_error::{
    Mp12OnlineSampleError, Mp12SingleUseCoinError, Mp12TrapdoorError, RecoveredOnlineSampleInputs,
};

/// Fixed byte length of the public deterministic `A'_bar` expansion seed `seed_a_bar` (`32`).
pub const TRAPDOOR_SEED_A_BAR_BYTE_LENGTH: usize = 32;

/// Inclusive minimum `[MP12]` module rank `ν` (`1`).
pub const MIN_TRAPDOOR_RANK: usize = 1;

/// Inclusive maximum `[MP12]` module rank `ν` (`63`).
pub const MAX_TRAPDOOR_RANK: usize = 63;

/// Inclusive minimum integer gadget base `b` (`2`).
pub const MIN_GADGET_BASE: u64 = 2;

/// Inclusive maximum integer gadget base `b` (`1_048_576`, `1_u64 << 20`).
pub const MAX_GADGET_BASE: u64 = 1_048_576;

/// Fixed number of homogeneous kernel hint columns appended in `A = [A_0 | A_1]` (`2`).
pub const HINT_COLUMN_COUNT: usize = 2;

/// Verified `[MP12]` Gaussian smoothing-parameter standard-deviation numerator (`3_016`, `3.016`).
pub const SMOOTHING_STD_NUMERATOR: u64 = 3_016;

/// Verified `[MP12]` Gaussian smoothing-parameter standard-deviation denominator (`1_000`, `3.016`).
pub const SMOOTHING_STD_DENOMINATOR: u64 = 1_000;

/// Verified `[MP12]` perturbation direct-CDF coset rounding width numerator (`4`, `r = 4`).
pub const PERTURBATION_ROUNDING_STD_NUMERATOR: u64 = 4;

/// Verified `[MP12]` perturbation direct-CDF coset rounding width denominator (`1`, `r = 4`).
pub const PERTURBATION_ROUNDING_STD_DENOMINATOR: u64 = 1;

/// Binary fixed-point shift `30` (`2^{30}` scale) for `Q30` cyclotomic evaluation and fine-grid perturbation draws.
pub const PERTURBATION_FINE_GRID_SHIFT: u32 = 30;

/// Integer rational denominator scale (`100_000_000`) for `u128::isqrt` step widths in `SampleG`.
pub const SAMPLE_G_WIDTH_SCALE: u64 = 100_000_000;

/// Inclusive maximum denominator for [`SpectralRatioBound`] (`1_000_000`).
pub const MAX_SPECTRAL_RATIO_DENOMINATOR: u64 = 1_000_000;

/// Verified default Planted-Bézout spectral-ratio ceiling numerator (`3`, `3 / 2 = 1.5`).
pub const DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_NUMERATOR: u64 = 3;

/// Verified default Planted-Bézout spectral-ratio ceiling denominator (`2`, `3 / 2 = 1.5`).
pub const DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_DENOMINATOR: u64 = 2;

/// Inclusive maximum deterministic trial budget for Planted-Bézout spectral-flatness rejection (`256`).
pub const MAX_BEZOUT_SPECTRAL_TRIALS: u32 = 256;

/// Inclusive maximum secret trapdoor coefficient magnitude (`16_384`, `1_u64 << 14`) for `R_0` and `R_Z`.
pub const MAX_TRAPDOOR_COEFF_ABS_BOUND: u64 = 16_384;

/// Default constant term `1` of the public linear hint polynomial `m_2(X) = 1 + 2 X`.
pub const DEFAULT_M2_CONST_COEFF: i64 = 1;

/// Default linear `X` coefficient `2` of the public linear hint polynomial `m_2(X) = 1 + 2 X`.
pub const DEFAULT_M2_X_COEFF: i64 = 2;

/// Fixed `8`-byte framing magic identifying packed `Mp12TrapdoorSecret` payloads (`*b"CTMP12T1"`).
pub const PACKED_TRAPDOOR_MAGIC: [u8; 8] = *b"CTMP12T1";

/// Closed identifier enumerating the `3` sub-Gaussian secret trapdoor (`R_0` and `R_Z`) distributions.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-TRAPDOOR-DIST-KIND-METADATA, BRANCH-TRAPDOOR-DIST-KIND-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: Mp12TrapdoorDistributionKind exposes canonical spellings, strictly ascending nonzero tags 1..=3, and boundary admission.
/// // Arrange: Mp12TrapdoorDistributionKind::ALL across all 3 closed variants.
/// // Act: inspect name and tag on all variants and admit "centered_binomial_eta2".
/// // Assert: spellings and tags match ("zero_centered_gaussian", 1), ("centered_binomial_eta2", 2), and ("uniform_ternary", 3), ALL ascends, and admission round-trips.
/// use lattice_capability::mp12_trapdoor::Mp12TrapdoorDistributionKind;
///
/// // Arrange
/// let all = Mp12TrapdoorDistributionKind::ALL;
///
/// // Act
/// let pairs = all.map(|k| (k.name(), k.tag()));
/// let admitted = Mp12TrapdoorDistributionKind::try_from_name("centered_binomial_eta2");
///
/// // Assert
/// assert_eq!(
///     pairs,
///     [
///         ("zero_centered_gaussian", 1_u8),
///         ("centered_binomial_eta2", 2_u8),
///         ("uniform_ternary", 3_u8),
///     ]
/// );
/// assert!(all.windows(2).all(|w| w[0] < w[1] && w[0].tag() < w[1].tag()));
/// assert_eq!(admitted, Ok(Mp12TrapdoorDistributionKind::CenteredBinomialEta2));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mp12TrapdoorDistributionKind {
    /// Zero-centered discrete Gaussian `D_{Z^d, σ, 0}` (`"zero_centered_gaussian"`, tag `1`).
    ZeroCenteredGaussian,
    /// Centered binomial `CBD_2` (`[-2, 2]^d`, `σ = 1`, `"centered_binomial_eta2"`, tag `2`).
    CenteredBinomialEta2,
    /// Constant-time uniform ternary `{-1, 0, 1}^d` (`"uniform_ternary"`, tag `3`).
    UniformTernary,
}

impl Mp12TrapdoorDistributionKind {
    /// Complete ordered array of all `3` closed [`Mp12TrapdoorDistributionKind`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 3] = [
        Self::ZeroCenteredGaussian,
        Self::CenteredBinomialEta2,
        Self::UniformTernary,
    ];
}

/// Two-arm return type for [`Mp12TrapdoorDistributionKind::try_from_name`] and `TryFrom<&str> for Mp12TrapdoorDistributionKind`.
pub type Mp12TrapdoorDistributionKindTryFromNameReturn =
    Result<Mp12TrapdoorDistributionKind, Mp12TrapdoorError>;

/// Bounded sub-Gaussian trapdoor distribution descriptor pairing [`Mp12TrapdoorDistributionKind`] with any rational [`GaussianWidth`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mp12TrapdoorDistribution {
    /// Zero-centered discrete Gaussian `D_{Z^d, width, 0}` with tail bound `width.tailcut_abs_bound()`.
    ZeroCenteredGaussian {
        /// Validated rational Gaussian standard deviation `σ = numerator / denominator`.
        width: GaussianWidth,
    },
    /// Centered binomial `CBD_2` (`[-2, 2]^d`, `σ = 1`, tail bound [`crate::discrete_gaussian::CBD2_ABS_BOUND`]).
    CenteredBinomialEta2,
    /// Constant-time uniform ternary (`{-1, 0, 1}^d`, tail bound [`crate::discrete_gaussian::TERNARY_ABS_BOUND`]).
    UniformTernary,
}

/// Closed identifier enumerating the `2` homogeneous kernel hint-column constructions for `A = [A_0 | A_1]`.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-HINT-KIND-METADATA, BRANCH-HINT-KIND-NAME-KNOWN
/// // Contract: Mp12HintColumnKind exposes canonical snake-case spellings, nonzero tags 1..=2, and boundary admission.
/// // Arrange: Mp12HintColumnKind::ALL across ErasedRzLinearHint and PlantedBezoutHint.
/// // Act: query name and tag on both variants and admit "planted_bezout_hint".
/// // Assert: pairs match ("erased_rz_linear_hint", 1) and ("planted_bezout_hint", 2), and admission returns Ok(PlantedBezoutHint).
/// use lattice_capability::mp12_trapdoor::Mp12HintColumnKind;
///
/// // Arrange
/// let all = Mp12HintColumnKind::ALL;
///
/// // Act
/// let pairs = all.map(|k| (k.name(), k.tag()));
/// let admitted = Mp12HintColumnKind::try_from_name("planted_bezout_hint");
///
/// // Assert
/// assert_eq!(
///     pairs,
///     [
///         ("erased_rz_linear_hint", 1_u8),
///         ("planted_bezout_hint", 2_u8),
///     ]
/// );
/// assert_eq!(admitted, Ok(Mp12HintColumnKind::PlantedBezoutHint));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mp12HintColumnKind {
    /// `R_Z`-erased linear hint (`A_1 = -A_0 * R_Z mod p`, `z_top = R_Z * [2; m_2]`, `"erased_rz_linear_hint"`, tag `1`).
    ErasedRzLinearHint,
    /// Planted-Bézout `(1 + f g, f)` hint (`d = (d̃, 1 + f g, f)`, `"planted_bezout_hint"`, tag `2`).
    PlantedBezoutHint,
}

impl Mp12HintColumnKind {
    /// Complete ordered array of all `2` closed [`Mp12HintColumnKind`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::ErasedRzLinearHint, Self::PlantedBezoutHint];
}

/// Two-arm return type for [`Mp12HintColumnKind::try_from_name`] and `TryFrom<&str> for Mp12HintColumnKind`.
pub type Mp12HintColumnKindTryFromNameReturn = Result<Mp12HintColumnKind, Mp12TrapdoorError>;

/// Typed constructor parameters for [`Mp12GadgetDescriptor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12GadgetDescriptorConstructorParams {
    /// Validated prime cyclotomic ring `R_p = Z_p[X]/(X^d + 1)`.
    pub ring: PrimeRingDescriptor,
    /// Module rank `ν` in `MIN_TRAPDOOR_RANK..=MAX_TRAPDOOR_RANK` (`1..=63`).
    pub module_rank: usize,
    /// Arbitrary integer gadget base `b` in `MIN_GADGET_BASE..=min(MAX_GADGET_BASE, p - 1)`.
    pub gadget_base: u64,
}

/// Two-arm return type for [`Mp12GadgetDescriptor::try_new`].
pub type Mp12GadgetDescriptorTryNewReturn = Result<Mp12GadgetDescriptor, Mp12TrapdoorError>;

/// Validated `[MP12]` `G`-trapdoor dimension and base-`b` gadget power descriptor over `R_p`.
///
/// # Examples
///
/// ```
/// // Covers: CR-08@v2, E93, E94, BRANCH-GADGET-VALID, BRANCH-SPECTRAL-RATIO-VALID
/// // Contract: Mp12GadgetDescriptor::try_new computes unique digit count b^{tau-1} < p < b^tau across power-of-2 and non-power-of-2 bases, and SpectralRatioBound::try_new canonicalizes by gcd.
/// // Arrange: CT_MLWE_CAT3_NTT_P (68_719_464_449) on Primary256 with non-power-of-two base b = 609 and rank 4, plus SpectralRatioBound 15/10.
/// // Act: construct Mp12GadgetDescriptor and SpectralRatioBound via try_new.
/// // Assert: gadget_digits equals 4 ([1, 609, 370_881, 225_866_529]), base_columns equals 24, extended_columns equals 26, and 15/10 canonicalizes to 3/2.
/// use lattice_capability::mp12_trapdoor::{
///     Mp12GadgetDescriptor, Mp12GadgetDescriptorConstructorParams, Mp12TrapdoorError,
///     SpectralRatioBound, SpectralRatioBoundConstructorParams,
/// };
/// use lattice_capability::ntt_ring::{
///     CT_MLWE_CAT3_NTT_P, CyclotomicDegree, PrimeRingDescriptor,
///     PrimeRingDescriptorConstructorParams,
/// };
///
/// // Arrange
/// let ring = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
///     degree: CyclotomicDegree::Primary256,
///     modulus: CT_MLWE_CAT3_NTT_P,
/// }).expect("CT_MLWE_CAT3_NTT_P valid");
///
/// // Act
/// let gadget = Mp12GadgetDescriptor::try_new(Mp12GadgetDescriptorConstructorParams {
///     ring,
///     module_rank: 4,
///     gadget_base: 609,
/// })?;
/// let ratio = SpectralRatioBound::try_new(SpectralRatioBoundConstructorParams {
///     numerator: 15,
///     denominator: 10,
/// })?;
///
/// // Assert
/// assert_eq!(gadget.gadget_digits(), 4);
/// assert_eq!(gadget.gadget_powers(), &[1, 609, 370_881, 225_866_529]);
/// assert_eq!((gadget.semi_random_columns(), gadget.gadget_columns(), gadget.base_columns(), gadget.extended_columns()), (8, 16, 24, 26));
/// assert_eq!((ratio.numerator(), ratio.denominator()), (3, 2));
/// # Ok::<(), Mp12TrapdoorError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12GadgetDescriptor {
    /// Validated prime cyclotomic ring `R_p`.
    pub(super) ring: PrimeRingDescriptor,
    /// Module rank `ν ∈ 1..=63`.
    pub(super) module_rank: usize,
    /// Arbitrary integer gadget base `2 <= b < p` (`b <= MAX_GADGET_BASE`).
    pub(super) gadget_base: u64,
    /// Unique digit count `τ >= 2` satisfying `b^{τ - 1} < p < b^τ`.
    pub(super) gadget_digits: usize,
    /// Semi-random HNF prefix column count `2 * ν` (`[I_ν | A'_bar]`).
    pub(super) semi_random_columns: usize,
    /// Gadget block column count `w = ν * τ`.
    pub(super) gadget_columns: usize,
    /// Base parity-matrix column count `μ_0 = 2 * ν + ν * τ`.
    pub(super) base_columns: usize,
    /// Extended parity-matrix column count `μ_0 + 2 <= MAX_MODULE_DIMENSION` (`256`).
    pub(super) extended_columns: usize,
    /// Precomputed ascending gadget powers `[1, b, ..., b^{τ - 1}]`.
    pub(super) gadget_powers: Vec<u64>,
}

/// Typed constructor parameters for [`SpectralRatioBound::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SpectralRatioBoundConstructorParams {
    /// Rational spectral-ratio ceiling numerator (`numerator >= denominator`).
    pub numerator: u64,
    /// Rational spectral-ratio ceiling denominator in `1..=MAX_SPECTRAL_RATIO_DENOMINATOR`.
    pub denominator: u64,
}

/// Two-arm return type for [`SpectralRatioBound::try_new`].
pub type SpectralRatioBoundTryNewReturn = Result<SpectralRatioBound, Mp12TrapdoorError>;

/// Validated `gcd`-canonicalized rational ceiling `numerator / denominator >= 1` on `max_k g_d(ζ_k) / min_k g_d(ζ_k)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SpectralRatioBound {
    /// Canonicalized reduced numerator (`>= denominator`).
    pub(super) numerator: u64,
    /// Canonicalized reduced denominator in `1..=MAX_SPECTRAL_RATIO_DENOMINATOR`.
    pub(super) denominator: u64,
}

/// Typed constructor parameters for [`Mp12PublicParityMatrix::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12PublicParityMatrixConstructorParams {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub descriptor: Mp12GadgetDescriptor,
    /// Public `32`-byte deterministic `A'_bar` expansion seed.
    pub seed_a_bar: [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH],
    /// Semi-random `ν × ν` submatrix `A'_bar ∈ R_p^{ν × ν}`.
    pub a_bar_prime_rows: Vec<Vec<RingPolynomial>>,
    /// Gadget-masked `ν × w` submatrix `A_{gad} = (G - [I_ν | A'_bar] * R_0) mod p ∈ R_p^{ν × w}`.
    pub a_gadget_rows: Vec<Vec<RingPolynomial>>,
}

/// Two-arm return type for [`Mp12PublicParityMatrix::try_new`].
pub type Mp12PublicParityMatrixTryNewReturn = Result<Mp12PublicParityMatrix, Mp12TrapdoorError>;

/// Validated Hermite-normal-form public parity matrix `A_0 = [I_ν | A'_bar | A_{gad}] ∈ R_p^{ν × μ_0}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12PublicParityMatrix {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub(super) descriptor: Mp12GadgetDescriptor,
    /// Public `32`-byte deterministic `A'_bar` expansion seed.
    pub(super) seed_a_bar: [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH],
    /// Semi-random `ν × ν` submatrix `A'_bar ∈ R_p^{ν × ν}`.
    pub(super) a_bar_prime_rows: Vec<Vec<RingPolynomial>>,
    /// Gadget-masked `ν × w` submatrix `A_{gad} ∈ R_p^{ν × w}`.
    pub(super) a_gadget_rows: Vec<Vec<RingPolynomial>>,
}

/// Typed constructor parameters moving `(2ν) × w` secret polynomials under [`Mp12TrapdoorSecret`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct Mp12TrapdoorSecretConstructorParams {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub descriptor: Mp12GadgetDescriptor,
    /// Bounded sub-Gaussian distribution governing `r0_rows`.
    pub distribution: Mp12TrapdoorDistribution,
    /// Public `32`-byte deterministic `A'_bar` expansion seed paired with `A_0`.
    pub seed_a_bar: [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH],
    /// Secret `(2ν) × w` trapdoor matrix `R_0 ∈ R^{(2ν) × w}`, scrubbed on refusal or `Drop`.
    pub r0_rows: Vec<Vec<SignedPolynomial>>,
}

/// Two-arm return type for [`Mp12TrapdoorSecret::try_new`].
pub type Mp12TrapdoorSecretTryNewReturn = Result<Mp12TrapdoorSecret, Mp12TrapdoorError>;

/// Zeroize-on-drop `[MP12]` secret trapdoor `T_0` holding `R_0 ∈ R^{(2ν) × w}` and `Q30` spectral norm metadata.
#[derive(Clone)]
pub struct Mp12TrapdoorSecret {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub(super) descriptor: Mp12GadgetDescriptor,
    /// Bounded sub-Gaussian distribution governing `r0_rows`.
    pub(super) distribution: Mp12TrapdoorDistribution,
    /// Public `32`-byte deterministic `A'_bar` expansion seed paired with `A_0`.
    pub(super) seed_a_bar: [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH],
    /// Private `(2ν) × w` secret trapdoor matrix `R_0`, scrubbed via `zeroize::Zeroize` on `Drop`.
    pub(super) r0_rows: Vec<Vec<SignedPolynomial>>,
    /// Private `Q30` canonical-embedding slot-wise Hermitian spectral norm bound `>= s_1(R_0)^2 * 2^{30}`, scrubbed on `Drop`.
    pub(super) max_slot_s1_squared_q30: u128,
}

/// Move-only constructor parameters moving offline `[MP12]` Algorithm 3 state under [`Mp12Perturbation`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Mp12PerturbationConstructorParams {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub descriptor: Mp12GadgetDescriptor,
    /// Spherical target preimage Gaussian width `s` (`s^2 > σ_G^2 + r^2`).
    pub target_width: GaussianWidth,
    /// Gadget preimage Gaussian width `σ_G` (`σ_G^2 >= b^2 + 1`).
    pub gadget_width: GaussianWidth,
    /// Secret top perturbation vector `p_1 ∈ R^{2ν}`.
    pub p1: Vec<SignedPolynomial>,
    /// Secret gadget-block perturbation vector `p_2 ∈ R^w`.
    pub p2: Vec<SignedPolynomial>,
    /// Secret precomputed semi-random syndrome component `w_bar = A_bar * (p_1 - R_0 * p_2) mod p ∈ R_p^ν`.
    pub w_bar: Vec<RingPolynomial>,
    /// Secret precomputed gadget syndrome component `w_gadget = G * p_2 mod p ∈ R_p^ν`.
    pub w_gadget: Vec<RingPolynomial>,
}

/// Two-arm return type for [`Mp12Perturbation::try_new`].
pub type Mp12PerturbationTryNewReturn = Result<Mp12Perturbation, Mp12TrapdoorError>;

/// Strictly move-only (`!Clone`, `!Copy`) zeroize-on-drop offline `[MP12]` Algorithm 3 perturbation `(p_1, p_2, w_bar, w_gadget)`.
pub struct Mp12Perturbation {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub(super) descriptor: Mp12GadgetDescriptor,
    /// Spherical target preimage Gaussian width `s`.
    pub(super) target_width: GaussianWidth,
    /// Gadget preimage Gaussian width `σ_G`.
    pub(super) gadget_width: GaussianWidth,
    /// Private top perturbation vector `p_1 ∈ R^{2ν}`, scrubbed on `Drop`.
    pub(super) p1: Vec<SignedPolynomial>,
    /// Private gadget-block perturbation vector `p_2 ∈ R^w`, scrubbed on `Drop`.
    pub(super) p2: Vec<SignedPolynomial>,
    /// Private precomputed semi-random syndrome component `w_bar ∈ R_p^ν`, scrubbed on `Drop`.
    pub(super) w_bar: Vec<RingPolynomial>,
    /// Private precomputed gadget syndrome component `w_gadget ∈ R_p^ν`, scrubbed on `Drop`.
    pub(super) w_gadget: Vec<RingPolynomial>,
}

/// Typed constructor parameters for [`Mp12ErasedRzHintBundle::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12ErasedRzHintBundleConstructorParams {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub descriptor: Mp12GadgetDescriptor,
    /// Two `ν`-element hint column vectors `A_1 = -A_0 * R_Z mod p ∈ R_p^{ν × 2}`.
    pub a1_columns: Vec<Vec<RingPolynomial>>,
    /// Exact integer kernel prefix `z_top = R_Z * [2; m_2] ∈ R^{μ_0}` (`A * (z_top, 2, m_2) ≡ 0 mod p`).
    pub z_top: Vec<SignedPolynomial>,
    /// Public second hint-coordinate polynomial `m_2 ∈ R`.
    pub m2: SignedPolynomial,
}

/// Two-arm return type for [`Mp12ErasedRzHintBundle::try_new`].
pub type Mp12ErasedRzHintBundleTryNewReturn = Result<Mp12ErasedRzHintBundle, Mp12TrapdoorError>;

/// Public `R_Z`-free 2-column linear kernel-hint bundle `(A_1, z_top, m_2)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12ErasedRzHintBundle {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub(super) descriptor: Mp12GadgetDescriptor,
    /// Two `ν`-element hint column vectors `A_1 ∈ R_p^{ν × 2}`.
    pub(super) a1_columns: Vec<Vec<RingPolynomial>>,
    /// Exact integer kernel prefix `z_top ∈ R^{μ_0}`.
    pub(super) z_top: Vec<SignedPolynomial>,
    /// Public second hint-coordinate polynomial `m_2 ∈ R`.
    pub(super) m2: SignedPolynomial,
}

/// Typed constructor parameters for [`Mp12PlantedBezoutHintBundle::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12PlantedBezoutHintBundleConstructorParams {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub descriptor: Mp12GadgetDescriptor,
    /// Two `ν`-element hint column vectors `[a_{μ_0 + 1}, a_{μ_0 + 2}] ∈ R_p^{ν × 2}`.
    pub a1_columns: Vec<Vec<RingPolynomial>>,
    /// Short fixed-weight ternary kernel prefix `d̃ ∈ R^{μ_0}`.
    pub d_tilde: Vec<SignedPolynomial>,
    /// Coprime Bézout coordinate `1 + f * g ∈ R` (`gcd_R(1 + f * g, f) = 1`).
    pub bezout_one_plus_fg: SignedPolynomial,
    /// Short fixed-weight ternary Bézout coordinate `f ∈ R`.
    pub bezout_f: SignedPolynomial,
    /// Self-adjoint Gram polynomial `g_d = ∑_j σ_{-1}(d_j) * d_j ∈ R` with strictly positive cyclotomic spectrum.
    pub gram_polynomial: SignedPolynomial,
}

/// Two-arm return type for [`Mp12PlantedBezoutHintBundle::try_new`].
pub type Mp12PlantedBezoutHintBundleTryNewReturn =
    Result<Mp12PlantedBezoutHintBundle, Mp12TrapdoorError>;

/// Public `z_{rand}`-free 2-column Planted-Bézout `(1 + f g, f)` kernel-hint bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12PlantedBezoutHintBundle {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub(super) descriptor: Mp12GadgetDescriptor,
    /// Two `ν`-element hint column vectors `[a_{μ_0 + 1}, a_{μ_0 + 2}] ∈ R_p^{ν × 2}`.
    pub(super) a1_columns: Vec<Vec<RingPolynomial>>,
    /// Short fixed-weight ternary kernel prefix `d̃ ∈ R^{μ_0}`.
    pub(super) d_tilde: Vec<SignedPolynomial>,
    /// Coprime Bézout coordinate `1 + f * g ∈ R`.
    pub(super) bezout_one_plus_fg: SignedPolynomial,
    /// Short fixed-weight ternary Bézout coordinate `f ∈ R`.
    pub(super) bezout_f: SignedPolynomial,
    /// Self-adjoint Gram polynomial `g_d ∈ R`.
    pub(super) gram_polynomial: SignedPolynomial,
}

/// Borrowed view over either an [`Mp12ErasedRzHintBundle`] or an [`Mp12PlantedBezoutHintBundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mp12HintBundleRef<'a> {
    /// Borrowed `R_Z`-erased linear hint bundle (`A * (z_top, 2, m_2) ≡ 0 mod p`).
    ErasedRz(&'a Mp12ErasedRzHintBundle),
    /// Borrowed Planted-Bézout `(1 + f g, f)` hint bundle (`A * (d̃, 1 + f g, f) ≡ 0 mod p`).
    PlantedBezout(&'a Mp12PlantedBezoutHintBundle),
}

/// Internal `Q30` fixed-point complex evaluation slot `(re, im)` scaled by `2^{30}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, zeroize::Zeroize)]
pub(super) struct ComplexQ30 {
    /// Real part scaled by `2^{30}`.
    pub(super) re: i128,
    /// Imaginary part scaled by `2^{30}`.
    pub(super) im: i128,
}

/// Internal unsigned `256`-bit little-endian 4-limb integer for exact `SampleG` nearest-plane numerators and widths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, zeroize::Zeroize)]
pub(super) struct U256 {
    /// Little-endian `u64` limbs (`limbs[0]` least significant).
    pub(super) limbs: [u64; 4],
}

/// Internal signed magnitude-and-sign `256`-bit integer for exact `SampleG` coset numerators.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, zeroize::Zeroize)]
pub(super) struct I256 {
    /// Unsigned `256`-bit magnitude.
    pub(super) magnitude: U256,
    /// Sign flag (`true` when strictly negative and `magnitude != 0`).
    pub(super) negative: bool,
}

/// Internal `Q30` minimum-and-maximum cyclotomic evaluation bounds of a self-adjoint Gram polynomial `g_d`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, zeroize::Zeroize)]
pub(super) struct GramSpectrumBoundsQ30 {
    /// Minimum real slot value `min_k g_d(ζ_k)` scaled by `2^{30}`.
    pub(super) min_q30: i128,
    /// Maximum real slot value `max_k g_d(ζ_k)` scaled by `2^{30}`.
    pub(super) max_q30: i128,
}

/// Internal precomputed `Q30` Schur-complement Cholesky factors and `R_0` evaluations across `d / 2` cyclotomic slots.
#[derive(zeroize::Zeroize)]
pub(super) struct SchurCholeskyPlanQ30 {
    /// Conditional-mean scalar `α = σ_G^2 / (s'^2 - σ_G^2)` scaled by `2^{30}`.
    pub(super) alpha_q30: i128,
    /// Effective spherical root `s' = √(s^2 - r^2)` scaled by `2^{30}`.
    pub(super) s_prime_q30: i128,
    /// Gadget-complement root `√(s'^2 - σ_G^2)` scaled by `2^{30}`.
    pub(super) scale_y2_q30: i128,
    /// Lower-triangular `(2ν) × (2ν)` Cholesky matrices `L̃(ζ_k)` (flattened row-major per slot `k ∈ 0..d/2`) in `Q30`.
    pub(super) slot_factors: Vec<Vec<ComplexQ30>>,
    /// Evaluated `R_0(ζ_k)` matrices (`[row][col][slot]`) in `Q30`.
    pub(super) r0_evals: Vec<Vec<Vec<ComplexQ30>>>,
}

/// Internal validated header metadata decoded from a `PACKED_TRAPDOOR_MAGIC`-framed `IssuanceSecret` payload.
pub(super) struct ParsedPackedTrapdoorHeader {
    /// Validated gadget and ring dimension descriptor from the header.
    pub(super) descriptor: Mp12GadgetDescriptor,
    /// Validated trapdoor sub-Gaussian distribution from the header.
    pub(super) distribution: Mp12TrapdoorDistribution,
    /// `32`-byte public `seed_a_bar` from the header.
    pub(super) seed_a_bar: [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH],
    /// Exact packed byte length of each `w`-polynomial row of `R_0`.
    pub(super) per_row_bytes: usize,
}

/// Internal parameter bundle for `Mp12TrapdoorEngine::sample_trapdoor_vector_by_distribution`.
#[derive(Clone, Copy)]
pub(super) struct InternalTrapdoorVectorSampleParams {
    /// Target cyclotomic degree `d ∈ {256, 128}`.
    pub(super) degree: crate::ntt_ring::CyclotomicDegree,
    /// Sub-Gaussian distribution for the vector draw.
    pub(super) distribution: Mp12TrapdoorDistribution,
    /// Number of polynomials to draw (`1..=MAX_MODULE_DIMENSION`).
    pub(super) polynomial_count: usize,
    /// Monotonic stream counter.
    pub(super) stream_counter: u64,
}

/// Internal borrowed coin-byte and transcript framing bundle for `sample_perturbation` and `sample_d`.
#[derive(Clone, Copy)]
pub(super) struct InternalCoinFramingPayload<'a> {
    /// Borrowed secret coin bytes.
    pub(super) coin_bytes: &'a [u8],
    /// Non-empty caller domain-separation tag.
    pub(super) domain_tag: &'a [u8],
    /// Public transcript context.
    pub(super) transcript_context: &'a [u8],
}
