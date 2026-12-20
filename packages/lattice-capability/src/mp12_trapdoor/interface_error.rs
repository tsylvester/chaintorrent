//! Secret-free uniquely owned thread-safe [`Mp12TrapdoorError`] enum and pre-effect single-use move-recovery errors
//! [`Mp12SingleUseCoinError`], [`RecoveredOnlineSampleInputs`], and [`Mp12OnlineSampleError`] for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseWrapper, SingleUseWrapperError};

use crate::discrete_gaussian::DiscreteGaussianError;
use crate::ntt_ring::{CyclotomicDegree, LatticeRingError};

use super::interface::Mp12Perturbation;
#[cfg(doc)]
use super::interface::{
    MAX_BEZOUT_SPECTRAL_TRIALS, MAX_GADGET_BASE, MAX_SPECTRAL_RATIO_DENOMINATOR,
    MAX_TRAPDOOR_COEFF_ABS_BOUND, MAX_TRAPDOOR_RANK, MIN_GADGET_BASE, MIN_TRAPDOOR_RANK,
    Mp12HintColumnKind, Mp12TrapdoorDistributionKind,
};

/// Secret-free uniquely owned thread-safe error surface for [`super`] `[MP12]` descriptors, trapdoor and hint
/// generation, algebraic relation verification, `SampleG`, `SampleD`, and `SecretWrapper` / `SingleUseWrapper` packing.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, E93, E94, BRANCH-ERRORS-AND-SINGLE-USE-RECOVERY
/// // Contract: Mp12TrapdoorError renders secret-free structural bounds and indices in Display without exposing secret trapdoor coefficients.
/// // Arrange: Mp12TrapdoorError::TrapdoorCoefficientOutOfBounds at (row 1, col 2, coeff 7) with max_abs_bound 30.
/// // Act: format the error via std::fmt::Display.
/// // Assert: diagnostic message contains indices 1, 2, 7 and bound 30 with no underlying source.
/// use std::error::Error;
/// use lattice_capability::mp12_trapdoor::Mp12TrapdoorError;
///
/// // Arrange
/// let err = Mp12TrapdoorError::TrapdoorCoefficientOutOfBounds {
///     row_index: 1,
///     col_index: 2,
///     coeff_index: 7,
///     max_abs_bound: 30,
/// };
///
/// // Act
/// let message = err.to_string();
///
/// // Assert
/// assert!(message.contains('1') && message.contains('2') && message.contains('7') && message.contains("30"));
/// assert!(err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mp12TrapdoorError {
    /// Boundary text matched no closed spelling in [`Mp12TrapdoorDistributionKind::ALL`].
    UnknownTrapdoorDistributionName {
        /// Unrecognized boundary spelling supplied to [`Mp12TrapdoorDistributionKind::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in [`Mp12HintColumnKind::ALL`].
    UnknownHintColumnKindName {
        /// Unrecognized boundary spelling supplied to [`Mp12HintColumnKind::try_from_name`].
        unrecognized_name: String,
    },
    /// Module rank `ν` fell outside `MIN_TRAPDOOR_RANK..=MAX_TRAPDOOR_RANK` (`1..=63`).
    RankOutOfBounds {
        /// Minimum admitted module rank ([`MIN_TRAPDOOR_RANK`]).
        min_rank: usize,
        /// Maximum admitted module rank ([`MAX_TRAPDOOR_RANK`]).
        max_rank: usize,
        /// Actual module rank supplied.
        actual_rank: usize,
    },
    /// Gadget base `b` fell outside `MIN_GADGET_BASE..=min(MAX_GADGET_BASE, p - 1)`.
    GadgetBaseOutOfBounds {
        /// Minimum admitted integer gadget base ([`MIN_GADGET_BASE`]).
        min_base: u64,
        /// Maximum admitted integer gadget base ([`MAX_GADGET_BASE`]).
        max_base: u64,
        /// Prime modulus `p` of the target ring (`b` must be strictly `< p`).
        modulus: u64,
        /// Actual gadget base supplied.
        actual_base: u64,
    },
    /// Extended parity-matrix column count `2ν + ν τ + 2` exceeded [`crate::ntt_ring::MAX_MODULE_DIMENSION`].
    ExtendedColumnsExceedMaximum {
        /// Maximum allowed module column count ([`crate::ntt_ring::MAX_MODULE_DIMENSION`]).
        max_columns: usize,
        /// Computed extended column count `2ν + ν τ + 2`.
        actual_columns: usize,
    },
    /// Rational spectral-ratio denominator was `0` or exceeded [`MAX_SPECTRAL_RATIO_DENOMINATOR`].
    SpectralRatioDenominatorOutOfBounds {
        /// Minimum allowed rational denominator (`1`).
        min_denominator: u64,
        /// Maximum allowed rational denominator ([`MAX_SPECTRAL_RATIO_DENOMINATOR`]).
        max_denominator: u64,
        /// Actual denominator supplied.
        actual_denominator: u64,
    },
    /// Rational spectral-ratio bound `numerator / denominator` was strictly below unity (`1`).
    SpectralRatioBelowUnity {
        /// Rejected numerator (`< denominator`).
        numerator: u64,
        /// Rejected denominator.
        denominator: u64,
    },
    /// Matrix or vector row count disagreed with the expected `[MP12]` dimension.
    MatrixRowCountMismatch {
        /// Expected row or vector count.
        expected_rows: usize,
        /// Actual row or vector count supplied.
        actual_rows: usize,
    },
    /// Matrix row or hint-vector column count disagreed with the expected `[MP12]` dimension.
    MatrixColumnCountMismatch {
        /// Zero-based offending row index (`0` for top-level column arrays or flat vectors).
        row_index: usize,
        /// Expected column count.
        expected_columns: usize,
        /// Actual column count supplied.
        actual_columns: usize,
    },
    /// Operand [`super::Mp12GadgetDescriptor`] disagreed with the expected descriptor.
    GadgetDescriptorMismatch {
        /// Expected cyclotomic degree.
        expected_degree: CyclotomicDegree,
        /// Expected prime modulus `p`.
        expected_modulus: u64,
        /// Expected module rank `ν`.
        expected_rank: usize,
        /// Expected integer gadget base `b`.
        expected_base: u64,
        /// Actual cyclotomic degree observed.
        actual_degree: CyclotomicDegree,
        /// Actual prime modulus `p` observed.
        actual_modulus: u64,
        /// Actual module rank `ν` observed.
        actual_rank: usize,
        /// Actual integer gadget base `b` observed.
        actual_base: u64,
    },
    /// Public parity matrix and secret trapdoor carried different `32`-byte `seed_a_bar` values.
    SeedABarMismatch,
    /// Syndrome slice length disagreed with module rank `ν`.
    SyndromeLengthMismatch {
        /// Expected syndrome length (`ν`).
        expected_rows: usize,
        /// Actual syndrome slice length supplied.
        actual_rows: usize,
    },
    /// Trapdoor or `R_Z` distribution coefficient tail bound exceeded [`MAX_TRAPDOOR_COEFF_ABS_BOUND`].
    TrapdoorDistributionBoundExceedsMaximum {
        /// Maximum allowed absolute coefficient bound ([`MAX_TRAPDOOR_COEFF_ABS_BOUND`]).
        max_abs_bound: u64,
        /// Actual distribution tail bound observed.
        actual_abs_bound: u64,
    },
    /// Secret trapdoor coefficient magnitude exceeded its distribution tail bound (secret value omitted).
    TrapdoorCoefficientOutOfBounds {
        /// Lowest zero-based offending row index in `0..2ν`.
        row_index: usize,
        /// Lowest zero-based offending column index in `0..w` within `row_index`.
        col_index: usize,
        /// Lowest zero-based offending polynomial coefficient index within `(row_index, col_index)`.
        coeff_index: usize,
        /// Inclusive maximum permitted coefficient magnitude.
        max_abs_bound: u64,
    },
    /// Seed or single-use sampling coin byte length fell outside `32..=1024`.
    SeedByteLengthOutOfBounds {
        /// Minimum allowed seed byte length (`32`).
        min_byte_length: usize,
        /// Maximum allowed seed byte length (`1024`).
        max_byte_length: usize,
        /// Actual declared byte length observed.
        actual_byte_length: usize,
    },
    /// Caller `domain_tag` slice was empty.
    EmptyDomainTag,
    /// Caller `domain_tag` slice exceeded `256` bytes.
    DomainTagExceedsMaximum {
        /// Maximum allowed domain-tag byte length (`256`).
        max_byte_length: usize,
        /// Actual domain-tag byte length supplied.
        actual_byte_length: usize,
    },
    /// Public `transcript_context` slice exceeded `65_536` bytes.
    TranscriptContextExceedsMaximum {
        /// Maximum allowed transcript-context byte length (`65_536`).
        max_byte_length: usize,
        /// Actual transcript-context byte length supplied.
        actual_byte_length: usize,
    },
    /// Planted-Bézout fixed-weight ternary Hamming weight fell outside `1..=degree`.
    BezoutWeightOutOfBounds {
        /// Minimum allowed nonzero Hamming weight (`1`).
        min_weight: usize,
        /// Maximum allowed Hamming weight (`degree.degree()`).
        max_weight: usize,
        /// Actual Hamming weight requested.
        actual_weight: usize,
    },
    /// Planted-Bézout spectral rejection trial budget fell outside `1..=MAX_BEZOUT_SPECTRAL_TRIALS`.
    BezoutTrialBudgetOutOfBounds {
        /// Minimum allowed trial budget (`1`).
        min_trials: u32,
        /// Maximum allowed trial budget ([`MAX_BEZOUT_SPECTRAL_TRIALS`]).
        max_trials: u32,
        /// Actual trial budget requested.
        actual_trials: u32,
    },
    /// Every deterministic trial in `0..max_trials` failed strict positivity or `spectral_ratio_bound`.
    SpectralFlatnessTrialBudgetExhausted {
        /// Total deterministic trials evaluated before failing closed.
        trials_attempted: u32,
    },
    /// Gadget sampling width `σ_G` failed the `[MP12]` scalar smoothing bound `σ_G^2 >= b^2 + 1`.
    GadgetWidthBelowSmoothingBound {
        /// Integer gadget base `b`.
        gadget_base: u64,
        /// Rejected `σ_G` numerator.
        width_numerator: u64,
        /// Rejected `σ_G` denominator.
        width_denominator: u64,
    },
    /// Spherical target width `s` failed `s^2 > σ_G^2 + r^2` or failed slot-wise Schur-complement Cholesky `Σ'_{1|2}(ζ_k) > 0`.
    TargetWidthBelowSmoothingBound {
        /// Rejected target width `s` numerator.
        target_numerator: u64,
        /// Rejected target width `s` denominator.
        target_denominator: u64,
        /// Gadget width `σ_G` numerator.
        gadget_numerator: u64,
        /// Gadget width `σ_G` denominator.
        gadget_denominator: u64,
        /// Lowest cyclotomic slot index `k` where `Σ'_{1|2}(ζ_k)` failed Cholesky positivity, or `None` when `s^2 <= σ_G^2 + r^2`.
        slot_index: Option<usize>,
        /// Lowest pivot row in `0..2ν` at `slot_index` where Cholesky positivity failed, or `None` when `s^2 <= σ_G^2 + r^2`.
        pivot_row: Option<usize>,
    },
    /// Public parity matrix and trapdoor failed `A'_bar` expansion or `(A_0 * [R_0; I_w])[row_index][col_index] == G[row_index][col_index]`.
    TrapdoorRelationInvalid {
        /// Lowest zero-based offending row index in `0..ν`.
        row_index: usize,
        /// Lowest zero-based offending column index.
        col_index: usize,
    },
    /// Public 2-column hint bundle failed homogeneous kernel membership `A * z_hint ≡ 0 (mod p)` at `row_index`.
    HintKernelRelationInvalid {
        /// Lowest zero-based offending row index in `0..ν`.
        row_index: usize,
    },
    /// Packed `Mp12TrapdoorSecret` wrapper carried non-`IssuanceSecret` form or malformed header framing/byte length.
    PackedTrapdoorHeaderInvalid,
    /// Underlying [`crate::ntt_ring`] error surfaced intact.
    LatticeRing(LatticeRingError),
    /// Underlying [`crate::discrete_gaussian`] error surfaced intact.
    DiscreteGaussian(DiscreteGaussianError),
    /// Underlying [`boundary_wrappers::secret_wrapper`] error surfaced intact.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper`] error surfaced intact.
    SingleUseWrapper(SingleUseWrapperError),
}

/// Move-only pre-effect single-use sampling refusal pairing a secret-free [`Mp12TrapdoorError`] reason with the
/// intact unconsumed [`SingleUseWrapper`] sampling coin.
pub struct Mp12SingleUseCoinError {
    /// Secret-free typed refusal reason explaining why sampling refused before committing the coin.
    pub reason: Mp12TrapdoorError,
    /// Uniquely owned unconsumed move-only [`SingleUseWrapper`] coin preserved intact for caller move recovery.
    pub(super) unconsumed_coin: Box<SingleUseWrapper>,
}

/// Move-only pair of unconsumed offline [`Mp12Perturbation`] and online [`SingleUseWrapper`] coin recovered from
/// [`Mp12OnlineSampleError::into_unconsumed`].
pub struct RecoveredOnlineSampleInputs {
    /// Intact unconsumed move-only offline `[MP12]` perturbation `(p_1, p_2, w_bar, w_gadget)`.
    pub perturbation: Mp12Perturbation,
    /// Intact unconsumed move-only online `SampleG` sampling coin.
    pub online_coin: SingleUseWrapper,
}

/// Move-only pre-effect online `SampleD` refusal pairing a secret-free [`Mp12TrapdoorError`] reason with the
/// intact unconsumed [`Mp12Perturbation`] and online [`SingleUseWrapper`] coin.
pub struct Mp12OnlineSampleError {
    /// Secret-free typed refusal reason explaining why `complete_sample_d` refused before consuming inputs.
    pub reason: Mp12TrapdoorError,
    /// Uniquely owned unconsumed move-only offline perturbation and online coin recoverable via [`Self::into_unconsumed`].
    pub(super) unconsumed: Box<RecoveredOnlineSampleInputs>,
}
