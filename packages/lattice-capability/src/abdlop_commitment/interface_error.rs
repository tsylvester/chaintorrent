//! Secret-free uniquely owned thread-safe [`AbdlopCommitmentError`] enum for [`super`].

use canonical_codec::field_frame::{CanonicalCodecError, EndianBoundaryError};

use crate::discrete_gaussian::DiscreteGaussianError;
use crate::ntt_ring::{CyclotomicDegree, LatticeRingError, ModulusSplittingKind};

#[cfg(doc)]
use super::interface::AbdlopBindingRegime;
use super::interface::{FiatShamirStage, RejectionSamplingMode};

/// Secret-free uniquely owned thread-safe error surface for [`super`] binding regimes, Fiat–Shamir stages,
/// rejection-sampling modes, `FiveModEight` commitment modulus rings, `ABDLOP` parameters, commitments,
/// compression hints, openings, exact binary-decomposition norm gadgets, approximate range projections,
/// `2`-for-`1` trace-packed garbage evaluations, and `E84` `cSHAKE256-512` round-chained QROM transcripts.
///
/// # Examples
///
/// ```
/// // Covers: X31, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// // Contract: AbdlopCommitmentError::fmt renders non-secret bounds, dimensions, stages, and execution counts alone.
/// // Arrange: AbdlopCommitmentError::ParallelRepetitionForbidden with requested_executions 4.
/// // Act: format the error via std::fmt::Display.
/// // Assert: formatted message includes requested execution count 4 without any secret data.
/// use lattice_capability::abdlop_commitment::AbdlopCommitmentError;
///
/// // Arrange
/// let err = AbdlopCommitmentError::ParallelRepetitionForbidden {
///     requested_executions: 4,
/// };
///
/// // Act
/// let rendered = err.to_string();
///
/// // Assert
/// assert!(rendered.contains('4'));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbdlopCommitmentError {
    /// Boundary text matched no closed canonical spelling in [`AbdlopBindingRegime::ALL`].
    UnknownBindingRegimeName {
        /// Unrecognized boundary spelling supplied to [`AbdlopBindingRegime::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no closed canonical spelling in [`FiatShamirStage::ALL`].
    UnknownFiatShamirStageName {
        /// Unrecognized boundary spelling supplied to [`FiatShamirStage::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no closed canonical spelling in [`RejectionSamplingMode::ALL`].
    UnknownRejectionModeName {
        /// Unrecognized boundary spelling supplied to [`RejectionSamplingMode::try_from_name`].
        unrecognized_name: String,
    },
    /// Single-prime commitment ring did not carry [`ModulusSplittingKind::FiveModEight`] (`E77` Lemma 2.6).
    ModulusSplittingNotFiveModEight {
        /// Rejected prime modulus not congruent to `5 (mod 8)`.
        modulus: u64,
        /// Observed cyclotomic splitting classification of `modulus`.
        actual_kind: ModulusSplittingKind,
    },
    /// Polynomial or ring element descriptor disagreed with the expected [`super::AbdlopModulusRing`].
    ModulusRingMismatch {
        /// Expected cyclotomic degree.
        expected_degree: CyclotomicDegree,
        /// Expected single-prime or composite CRT modulus `q`.
        expected_modulus: u128,
        /// Actual operand cyclotomic degree.
        actual_degree: CyclotomicDegree,
        /// Actual operand single-prime or composite CRT modulus.
        actual_modulus: u128,
    },
    /// `ABDLOP` Ajtai commitment row count `n` fell outside `1..=MAX_MODULE_DIMENSION`.
    AjtaiRowCountOutOfBounds {
        /// Minimum allowed Ajtai row count (`1`).
        min_rows: usize,
        /// Maximum allowed Ajtai row count (`MAX_MODULE_DIMENSION`).
        max_rows: usize,
        /// Actual Ajtai row count supplied.
        actual_rows: usize,
    },
    /// `ABDLOP` Ajtai message column count `m_1` fell outside `1..=MAX_MODULE_DIMENSION`.
    AjtaiColCountOutOfBounds {
        /// Minimum allowed Ajtai column count (`1`).
        min_cols: usize,
        /// Maximum allowed Ajtai column count (`MAX_MODULE_DIMENSION`).
        max_cols: usize,
        /// Actual Ajtai column count supplied.
        actual_cols: usize,
    },
    /// `ABDLOP` BDLOP message row count `ℓ` exceeded `MAX_MODULE_DIMENSION`.
    BdlopRowCountOutOfBounds {
        /// Maximum allowed BDLOP row count (`MAX_MODULE_DIMENSION`).
        max_rows: usize,
        /// Actual BDLOP row count supplied.
        actual_rows: usize,
    },
    /// `ABDLOP` randomness column count `m_2` fell outside `(ajtai_rows_n + 1)..=MAX_MODULE_DIMENSION`.
    RandomnessColCountOutOfBounds {
        /// Minimum allowed randomness column count (`ajtai_rows_n + 1`).
        min_cols: usize,
        /// Maximum allowed randomness column count (`MAX_MODULE_DIMENSION`).
        max_cols: usize,
        /// Actual randomness column count supplied.
        actual_cols: usize,
    },
    /// `ABDLOP` short randomness infinity bound `ν` fell outside `1..=CBD2_ABS_BOUND`.
    RandomnessBoundOutOfBounds {
        /// Minimum allowed randomness bound (`1`).
        min_bound: u64,
        /// Maximum allowed randomness bound (`CBD2_ABS_BOUND`).
        max_bound: u64,
        /// Actual randomness bound supplied.
        actual_bound: u64,
    },
    /// Bit-cutting `d_cut_bits` or `gamma_cut` decomposition was requested under [`AbdlopBindingRegime::StatisticallyBindingRegimeA`].
    CompressionForbiddenInRegimeA {
        /// Nonzero or paired cut bit width supplied.
        d_cut_bits: u32,
        /// Nonzero or paired `w` decomposition divisor supplied.
        gamma_cut: u64,
    },
    /// [`AbdlopBindingRegime::StatisticallyBindingRegimeA`] omitted a positive `stat_binding_b_bar` bound (`None` or `Some(0)`).
    StatisticalBindingBoundMissing,
    /// [`AbdlopBindingRegime::StatisticallyBindingRegimeA`] violated `(2 * B_bar + 1)^2 < q` or `q^n >= 4 * (2 * B_bar + 1)^{2 * (m_1 + m_2)}` (`S38`).
    StatisticalBindingThresholdViolated {
        /// Supplied witness/randomness infinity bound `B_bar`.
        b_bar: u64,
        /// Supplied Ajtai row count `n`.
        ajtai_rows_n: usize,
        /// Supplied Ajtai witness column count `m_1`.
        ajtai_cols_m1: usize,
        /// Supplied randomness column count `m_2`.
        randomness_cols_m2: usize,
        /// Commitment ring modulus `q`.
        modulus: u128,
    },
    /// `Power2Round_q` cut bit width `d_cut_bits` was greater than or equal to `modulus_bits`.
    CutBitWidthOutOfBounds {
        /// Inclusive maximum allowed cut bit width (`modulus_bits - 1`).
        max_bits: u32,
        /// Actual `d_cut_bits` supplied.
        actual_bits: u32,
    },
    /// `CompressingRegimeB` `gamma_cut` violated parity, `2 * gamma_cut < q`, `gamma_cut | (q - 1)`, or `2^{d_cut_bits} * κ_c * d <= 2 * gamma_cut`.
    InvalidCompressionDivisor {
        /// Rejected compression divisor `gamma_cut`.
        gamma_cut: u64,
        /// Commitment ring modulus `q`.
        modulus: u128,
    },
    /// Challenge infinity bound `κ_c` fell outside `1..=MAX_CHALLENGE_KAPPA` or violated `2 * κ_c < smallest_prime_factor` (`E77` Lemma 2.6).
    ChallengeKappaOutOfBounds {
        /// Minimum allowed challenge infinity bound (`1`).
        min_kappa: u64,
        /// Global maximum challenge infinity bound (`MAX_CHALLENGE_KAPPA`).
        max_kappa: u64,
        /// Smallest prime factor `q_smallest` of the commitment modulus ring.
        smallest_prime_factor: u64,
        /// Actual `challenge_kappa` supplied.
        actual_kappa: u64,
    },
    /// Challenge operator-norm bound `η` fell outside `1..=MAX_CHALLENGE_ETA` (`E77` Lemma 2.15).
    ChallengeEtaOutOfBounds {
        /// Minimum allowed challenge operator-norm bound (`1`).
        min_eta: u64,
        /// Maximum allowed challenge operator-norm bound (`MAX_CHALLENGE_ETA`).
        max_eta: u64,
        /// Actual `challenge_eta` supplied.
        actual_eta: u64,
    },
    /// Approximate-range projection row count fell outside `d..=MAX_PROJECTION_ROWS` or was not a multiple of `d`.
    ProjectionRowsInvalid {
        /// Target cyclotomic degree `d`.
        degree: CyclotomicDegree,
        /// Global maximum projection row count (`MAX_PROJECTION_ROWS`).
        max_rows: usize,
        /// Actual `projection_rows` supplied.
        actual_rows: usize,
    },
    /// Approximate-range projected column count fell outside `d..=MAX_PROJECTED_COLUMNS` or was not a multiple of `d`.
    ProjectedColumnsInvalid {
        /// Target cyclotomic degree `d`.
        degree: CyclotomicDegree,
        /// Global maximum projected column count (`MAX_PROJECTED_COLUMNS`).
        max_columns: usize,
        /// Actual `projected_columns` supplied.
        actual_columns: usize,
    },
    /// Soundness-boosting garbage polynomial count `λ` was odd or fell outside `MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA`.
    GarbageBoostLambdaInvalid {
        /// Minimum allowed even `λ` (`MIN_GARBAGE_BOOST_LAMBDA`).
        min_lambda: usize,
        /// Maximum allowed even `λ` (`MAX_GARBAGE_BOOST_LAMBDA`).
        max_lambda: usize,
        /// Actual `garbage_boost_lambda` supplied.
        actual_lambda: usize,
    },
    /// One or more squared `L2` response ceilings (`max_z1_l2_squared`, `max_z2_l2_squared`, `max_projection_l2_squared`) equaled `0`.
    NormCeilingZero,
    /// `SecretWrapper` seed declared byte length fell outside `MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH`.
    SeedByteLengthOutOfBounds {
        /// Minimum allowed seed byte length (`MIN_SAMPLER_SEED_BYTE_LENGTH`).
        min_byte_length: usize,
        /// Maximum allowed seed byte length (`MAX_SAMPLER_SEED_BYTE_LENGTH`).
        max_byte_length: usize,
        /// Actual declared byte length on the seed form descriptor.
        actual_byte_length: usize,
    },
    /// Caller `domain_tag` or Fiat–Shamir `context_tag` slice was empty.
    EmptyDomainTag,
    /// Caller `domain_tag` or Fiat–Shamir `context_tag` byte length exceeded `MAX_DOMAIN_TAG_BYTE_LENGTH`.
    DomainTagExceedsMaximum {
        /// Maximum allowed domain-tag byte length (`MAX_DOMAIN_TAG_BYTE_LENGTH`).
        max_byte_length: usize,
        /// Actual domain-tag byte length supplied.
        actual_byte_length: usize,
    },
    /// Fiat–Shamir statement or stage message byte slice was empty or exceeded `MAX_FIELD_FRAME_BYTES`.
    TranscriptBytesOutOfBounds {
        /// Minimum allowed transcript slice byte length (`1`).
        min_bytes: usize,
        /// Maximum allowed transcript slice byte length (`MAX_FIELD_FRAME_BYTES`).
        max_bytes: usize,
        /// Actual transcript slice byte length supplied.
        actual_bytes: usize,
    },
    /// Module polynomial vector or hint vector length disagreed with the required arity or `1..=MAX_MODULE_DIMENSION`.
    VectorLengthMismatch {
        /// Expected polynomial vector length.
        expected_length: usize,
        /// Actual polynomial vector length supplied.
        actual_length: usize,
    },
    /// Public commitment matrix parameters or `AbdlopProjectionMatrix` dimensions disagreed with expected dimensions.
    MatrixDimensionMismatch {
        /// Expected row dimension.
        expected_rows: usize,
        /// Expected column dimension.
        expected_columns: usize,
        /// Actual row dimension supplied.
        actual_rows: usize,
        /// Actual column dimension supplied.
        actual_columns: usize,
    },
    /// Polynomial operand cyclotomic degree disagreed with the expected [`CyclotomicDegree`].
    DegreeMismatch {
        /// Expected cyclotomic degree.
        expected_degree: CyclotomicDegree,
        /// Actual operand cyclotomic degree.
        actual_degree: CyclotomicDegree,
    },
    /// Secret randomness polynomial `s_2` contained a coefficient exceeding `randomness_bound_nu` (secret value omitted).
    SecretRandomnessBoundExceeded {
        /// Lowest zero-based offending polynomial index in `s_2`.
        polynomial_index: usize,
        /// Lowest zero-based offending coefficient index within `polynomial_index`.
        coefficient_index: usize,
        /// Inclusive maximum permitted magnitude `ν`.
        max_abs_bound: u64,
    },
    /// Constant-time fixed-point rejection sampling aborted this masking trial (`Rej1`, `Rej2`, or `Rej0`).
    RejectionSampleAborted {
        /// Rejection-sampling mode that aborted the candidate response.
        mode: RejectionSamplingMode,
    },
    /// Public opening response `z_1` or `z_2` exceeded its configured squared Euclidean `L2` ceiling.
    OpeningNormExceeded {
        /// Configured inclusive squared `L2` ceiling.
        max_l2_squared: u128,
        /// Actual squared `L2` norm observed on the opening response.
        actual_l2_squared: u128,
    },
    /// Public compression hint fell outside the bijective half-open residue system `(-m/2, m/2]` (`m = (q - 1) / γ`).
    HintCoefficientOutOfBounds {
        /// Lowest zero-based offending hint polynomial index.
        polynomial_index: usize,
        /// Lowest zero-based offending coefficient index within `polynomial_index`.
        coefficient_index: usize,
        /// Inclusive minimum valid hint `-(m - 1) / 2`.
        min_hint: i128,
        /// Inclusive maximum valid hint `m / 2`.
        max_hint: i128,
        /// Out-of-range hint coefficient observed.
        actual_hint: i64,
    },
    /// `ABDLOP` linear matrix relation (`gamma_cut == 0`) or `UseGHint_q` high-bits check (`gamma_cut > 0`) failed.
    OpeningRelationMismatch,
    /// Exact binary-decomposition norm residual claim count fell outside `1..=MAX_EXACT_NORM_CLAIMS`.
    ExactClaimCountOutOfBounds {
        /// Minimum allowed exact-norm claim count (`1`).
        min_claims: usize,
        /// Maximum allowed exact-norm claim count (`MAX_EXACT_NORM_CLAIMS`).
        max_claims: usize,
        /// Actual exact-norm claim count supplied.
        actual_claims: usize,
    },
    /// Commitment modulus `q` violated the `E77` Theorem 5.3 integer-lifting wrap-free condition `3 * β^2 + B_e^2 < q` (`X29`).
    WrapFreeModulusTooSmall {
        /// Exact squared `L2` claim bound `β^2`.
        bound_squared: u128,
        /// Approximate range projection squared `L2` bound `B_e^2`.
        projection_l2_bound_squared: u128,
        /// Commitment modulus `q`.
        modulus: u128,
    },
    /// Secret witness vector squared `L2` norm exceeded `bound_squared` (secret `actual_l2_squared` omitted, `X29`).
    ExactNormBoundExceeded {
        /// Public inclusive squared `L2` claim bound `β^2`.
        max_l2_squared: u128,
    },
    /// Bimodal projection sign `b^{(e)}` was neither `-1` nor `1`.
    InvalidBimodalSign {
        /// Rejected bimodal sign value.
        actual_sign: i8,
    },
    /// Approximate-range projected response `z^{(e)}` exceeded `max_projection_l2_squared`.
    ProjectionNormExceeded {
        /// Configured inclusive squared `L2` ceiling `B_e^2`.
        max_l2_squared: u128,
        /// Actual squared `L2` norm observed on `z^{(e)}`.
        actual_l2_squared: u128,
    },
    /// Garbage masking polynomial `g_j` failed to vanish at anchor coefficient `0` or `d / 2` (`E77` §4.4).
    GarbageMaskNonZeroAnchor {
        /// Lowest zero-based offending garbage polynomial index in `0..(λ / 2)`.
        polynomial_index: usize,
        /// Lowest offending anchor coefficient index (`0` or `d / 2`).
        coefficient_index: usize,
    },
    /// Trace-packed evaluation polynomial `h_j` failed to vanish at constant (`0`) or middle (`d / 2`) coefficient (`E77` Lemma 4.7).
    TraceGarbageEvaluationNonZero {
        /// Lowest zero-based offending packed evaluation polynomial index in `0..(λ / 2)`.
        polynomial_index: usize,
        /// Lowest offending anchor coefficient index (`0` or `d / 2`).
        coefficient_index: usize,
    },
    /// Outer parallel protocol repetition `execution_count != 1` was refused (`E83` Theorems 5–6, `X31`).
    ParallelRepetitionForbidden {
        /// Disallowed requested parallel execution count.
        requested_executions: usize,
    },
    /// `E84` QROM Fiat–Shamir round chaining received a `previous_digest` from the wrong preceding [`FiatShamirStage`].
    InvalidStageTransition {
        /// Required preceding `E84` Fiat–Shamir stage.
        expected_previous_stage: FiatShamirStage,
        /// Actual stage tag carried on `previous_digest`.
        actual_previous_stage: FiatShamirStage,
        /// Target stage being derived.
        target_stage: FiatShamirStage,
    },
    /// Constant-coefficient evaluation relation count fell outside `1..=MAX_EVALUATION_RELATIONS`.
    EvaluationCountOutOfBounds {
        /// Minimum allowed evaluation relation count (`1`).
        min_evaluations: usize,
        /// Maximum allowed evaluation relation count (`MAX_EVALUATION_RELATIONS`).
        max_evaluations: usize,
        /// Actual `evaluation_count` supplied.
        actual_evaluations: usize,
    },
    /// Full-ring quadratic relation batch count fell outside `1..=MAX_BATCHED_QUADRATIC_RELATIONS`.
    QuadraticBatchCountOutOfBounds {
        /// Minimum allowed quadratic relation count (`1`).
        min_relations: usize,
        /// Maximum allowed quadratic relation count (`MAX_BATCHED_QUADRATIC_RELATIONS`).
        max_relations: usize,
        /// Actual `quadratic_count` supplied.
        actual_relations: usize,
    },
    /// Candidate symmetric challenge coefficient exceeded `challenge_kappa` in magnitude.
    ChallengeCoefficientOutOfBounds {
        /// Lowest zero-based offending coefficient index.
        index: usize,
        /// Inclusive permitted magnitude `κ_c`.
        max_abs_kappa: u64,
        /// Out-of-bounds coefficient value observed at `index`.
        actual_coefficient: i64,
    },
    /// Candidate challenge polynomial violated `σ_{-1}(c) == c` conjugation symmetry (`c[d/2] == 0` and `c[j] + c[d - j] == 0`).
    ChallengeNotConjugateSymmetric {
        /// Lowest offending coefficient index in `1..=(d / 2)`.
        index: usize,
    },
    /// Candidate symmetric challenge exceeded exact multi-limb Lemma 2.15 operator-norm bound `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= η^{64}`.
    ChallengeOperatorNormExceeded {
        /// Configured operator-norm ceiling `η`.
        max_eta: u64,
    },
    /// All `MAX_CHALLENGE_SAMPLE_TRIALS` (`256`) unbiased `S^{σ_{-1}}_{κ_c}` trials exceeded `challenge_eta^{64}`.
    ChallengeOperatorNormBudgetExhausted {
        /// Deterministic trial budget exhausted (`MAX_CHALLENGE_SAMPLE_TRIALS`).
        max_trials: usize,
        /// Under-sized operator-norm ceiling `η`.
        max_eta: u64,
    },
    /// Decoded `FieldFrame` header or polynomial coefficient arity disagreed with target `ABDLOP` commitment parameters.
    InvalidCommitmentFrameEncoding,
    /// Underlying cyclotomic ring, NTT, CRT, or norm check failed in [`crate::ntt_ring`].
    LatticeRing(LatticeRingError),
    /// Underlying constant-time Gaussian, `CBD_2`, or ternary sampling failed in [`crate::discrete_gaussian`].
    DiscreteGaussian(DiscreteGaussianError),
    /// Underlying `FieldFrame` schema or wire framing failed in [`canonical_codec::field_frame`].
    CanonicalCodec(CanonicalCodecError),
    /// Underlying `BS33` `LittleEndianU64Coeffs` or `QrvmUint512Word` check failed in [`canonical_codec::field_frame`].
    EndianBoundary(EndianBoundaryError),
}
