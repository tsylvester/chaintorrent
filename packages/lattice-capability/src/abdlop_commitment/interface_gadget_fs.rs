//! Parameter, payload, and return types for the exact (`c_bar = 1, α_slack = 1`) binary-decomposition `L2` norm
//! gadget, `Bin_1` approximate-range projection, `2`-for-`1` `σ_{-1}`-trace garbage packing, `E84` `cSHAKE256-512`
//! round-chained QROM Fiat–Shamir stages, and cohesive [`IAbdlopCommitmentCapability`] trait.

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::discrete_gaussian::GaussianWidth;
use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

use super::interface::{
    AbdlopCommitmentError, AbdlopModulusRing, AbdlopProjectionMatrix, AbdlopRingElement,
    AbdlopSymmetricChallenge, ExactNormClaim, ExactNormSlackGadget, QromChainingDigest,
};
use super::interface_ops::{
    CommitMessagesParams, CommitMessagesPayload, CommitMessagesReturn, ComputeMaskedRoundParams,
    ComputeMaskedRoundPayload, ComputeMaskedRoundReturn, ComputeOpeningResponseParams,
    ComputeOpeningResponsePayload, ComputeOpeningResponseReturn, DecodeCommitmentFrameParams,
    DecodeCommitmentFramePayload, DecodeCommitmentFrameReturn, EncodeCommitmentFrameParams,
    EncodeCommitmentFramePayload, EncodeCommitmentFrameReturn, EvaluateRejectionSampleParams,
    EvaluateRejectionSamplePayload, EvaluateRejectionSampleReturn, ExpandPublicMatrixParams,
    ExpandPublicMatrixPayload, ExpandPublicMatrixReturn, SampleAbdlopMasksParams,
    SampleAbdlopMasksPayload, SampleAbdlopMasksReturn, VerifyOpeningRelationParams,
    VerifyOpeningRelationPayload, VerifyOpeningRelationReturn,
};

/// Parameters slot for [`IAbdlopCommitmentCapability::conjugate_inner_product`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConjugateInnerProductParams {
    /// Expected validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::conjugate_inner_product`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct ConjugateInnerProductPayload<'a> {
    /// Left module vector `u ∈ R_q^L` (`1..=MAX_MODULE_DIMENSION`).
    pub lhs: &'a [AbdlopRingElement],
    /// Right module vector `v ∈ R_q^L` matching `lhs.len()`.
    pub rhs: &'a [AbdlopRingElement],
}

/// Success return value of [`IAbdlopCommitmentCapability::conjugate_inner_product`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ConjugateInnerProductSuccessReturn {
    /// Conjugate inner product `T(lhs, rhs) = ∑_k σ_{-1}(lhs_k) * rhs_k mod q` placing `⟨lhs, rhs⟩ mod q` at index `0`.
    pub product: AbdlopRingElement,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::conjugate_inner_product`].
pub type ConjugateInnerProductReturn =
    Result<ConjugateInnerProductSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::decompose_exact_l2_norm_slack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecomposeExactL2NormSlackParams {
    /// Target validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
    /// Public exact squared Euclidean `L2` claim bound `β_i^2`.
    pub bound_squared: u128,
    /// Approximate-range projection squared `L2` bound `B_e^2` checked under `3 * β_i^2 + B_e^2 < q`.
    pub projection_l2_bound_squared: u128,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::decompose_exact_l2_norm_slack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecomposeExactL2NormSlackPayload<'a> {
    /// Secret witness polynomial vector `w_i ∈ R^{L_i}` (`1..=MAX_MODULE_DIMENSION`).
    pub witness_vector: &'a [SignedPolynomial],
}

/// Success return value of [`IAbdlopCommitmentCapability::decompose_exact_l2_norm_slack`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct DecomposeExactL2NormSlackSuccessReturn {
    /// Zeroize-on-drop exact binary slack polynomial `x_i ∈ {0, 1}^d` and power weights `p_i ∈ R_q`.
    pub gadget: ExactNormSlackGadget,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::decompose_exact_l2_norm_slack`].
pub type DecomposeExactL2NormSlackReturn =
    Result<DecomposeExactL2NormSlackSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::evaluate_exact_norm_residuals`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluateExactNormResidualsParams {
    /// Expected validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
    /// Approximate-range projection squared `L2` bound `B_e^2` enforced via `3 * β_i^2 + B_e^2 < q`.
    pub projection_l2_bound_squared: u128,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::evaluate_exact_norm_residuals`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct EvaluateExactNormResidualsPayload<'a> {
    /// Non-empty slice of `1..=MAX_EXACT_NORM_CLAIMS` exact squared `L2` norm claims.
    pub claims: &'a [ExactNormClaim],
    /// Non-empty slice of `1..=MAX_MODULE_DIMENSION` binary witness polynomials `x' ∈ R_q^k`.
    pub binary_elements: &'a [AbdlopRingElement],
}

/// Success return value of [`IAbdlopCommitmentCapability::evaluate_exact_norm_residuals`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct EvaluateExactNormResidualsSuccessReturn {
    /// Binary constraint residual `G(x') = T(x', x' - 1_d) mod q` (`[G(x')]_0 == 0` when `x' ∈ {0, 1}^{k * d}`).
    pub binary_residual: AbdlopRingElement,
    /// Per-claim exact `L2` residuals `I_i(w_i, x_i) = T(w_i, w_i) + T(p_i, x_i) - β_i^2 mod q`.
    pub norm_residuals: Vec<AbdlopRingElement>,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::evaluate_exact_norm_residuals`].
pub type EvaluateExactNormResidualsReturn =
    Result<EvaluateExactNormResidualsSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::project_approximate_range`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProjectApproximateRangeParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}` across `witness_vector` and `mask_ye`.
    pub degree: CyclotomicDegree,
    /// Degree-aligned projection row count `N_{proj}` (`d..=MAX_PROJECTION_ROWS`).
    pub projection_rows: usize,
    /// Bimodal sign `b^{(e)} ∈ {-1, 1}` applied to `R^{(e)} * e^{(e)}`.
    pub bimodal_sign: i8,
    /// Validated rational Gaussian masking standard deviation `σ_e`.
    pub width: GaussianWidth,
    /// Inclusive squared Euclidean `L2` ceiling `B_e^2` on `z^{(e)}`.
    pub max_projection_l2_squared: u128,
    /// Monotonic public stream counter domain-separating `BimodalRej0` draws.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::project_approximate_range`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct ProjectApproximateRangePayload<'a> {
    /// Borrowed `SecretWrapper` seed driving constant-time `BimodalRej0` rejection sampling.
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=MAX_DOMAIN_TAG_BYTE_LENGTH` bytes).
    pub domain_tag: &'a [u8],
    /// `RO1`-derived `Bin_1` projection matrix `R^{(e)} ∈ {-1, 0, 1}^{projection_rows × (witness_vector.len() * d)}`.
    pub projection_matrix: &'a AbdlopProjectionMatrix,
    /// Witness vector `e^{(e)} ∈ R^L` (`1..=MAX_MODULE_DIMENSION`).
    pub witness_vector: &'a [SignedPolynomial],
    /// Gaussian projection mask `y^{(e)} ∈ R^{projection_rows / d}`.
    pub mask_ye: &'a [SignedPolynomial],
}

/// Success return value of [`IAbdlopCommitmentCapability::project_approximate_range`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectApproximateRangeSuccessReturn {
    /// Accepted projected response `z^{(e)} = b^{(e)} * R^{(e)} * e^{(e)} + y^{(e)} ∈ R^{projection_rows / d}`.
    pub projected_response: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::project_approximate_range`].
pub type ProjectApproximateRangeReturn =
    Result<ProjectApproximateRangeSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::verify_approximate_range_bound`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyApproximateRangeBoundParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}` across `projected_response`.
    pub degree: CyclotomicDegree,
    /// Degree-aligned projection row count `N_{proj}` (`d..=MAX_PROJECTION_ROWS`).
    pub projection_rows: usize,
    /// Inclusive squared Euclidean `L2` ceiling `B_e^2` enforced on `z^{(e)}`.
    pub max_projection_l2_squared: u128,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::verify_approximate_range_bound`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyApproximateRangeBoundPayload<'a> {
    /// Candidate projected response `z^{(e)} ∈ R^{projection_rows / d}`.
    pub projected_response: &'a [SignedPolynomial],
}

/// Success return value of [`IAbdlopCommitmentCapability::verify_approximate_range_bound`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyApproximateRangeBoundSuccessReturn {
    /// Verified exact squared Euclidean `L2` norm `‖z^{(e)}‖_2^2 <= max_projection_l2_squared`.
    pub l2_norm_squared: u128,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::verify_approximate_range_bound`].
pub type VerifyApproximateRangeBoundReturn =
    Result<VerifyApproximateRangeBoundSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::pack_trace_garbage_evaluations`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackTraceGarbageEvaluationsParams {
    /// Expected validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
    /// Even `2`-for-`1` trace-packed garbage evaluation count `λ` (`MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA`).
    pub garbage_boost_lambda: usize,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::pack_trace_garbage_evaluations`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackTraceGarbageEvaluationsPayload<'a> {
    /// `λ / 2` masking garbage polynomials `g_j ∈ R_q` with `g_j[0] == g_j[d / 2] == 0`.
    pub garbage_masks: &'a [AbdlopRingElement],
    /// `λ` aggregated constant-coefficient polynomials `(a^{(0)}, b^{(0)}, ..., a^{(λ/2 - 1)}, b^{(λ/2 - 1)})`.
    pub aggregated_pairs: &'a [AbdlopRingElement],
}

/// Success return value of [`IAbdlopCommitmentCapability::pack_trace_garbage_evaluations`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct PackTraceGarbageEvaluationsSuccessReturn {
    /// `λ / 2` packed evaluation polynomials `h_j = g_j + Tr(a^{(j)}) + X^{d/2} * Tr(b^{(j)}) mod q`.
    pub packed_evaluations: Vec<AbdlopRingElement>,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::pack_trace_garbage_evaluations`].
pub type PackTraceGarbageEvaluationsReturn =
    Result<PackTraceGarbageEvaluationsSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::verify_trace_garbage_vanishing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyTraceGarbageVanishingParams {
    /// Expected validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
    /// Even `2`-for-`1` trace-packed garbage evaluation count `λ` (`MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA`).
    pub garbage_boost_lambda: usize,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::verify_trace_garbage_vanishing`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct VerifyTraceGarbageVanishingPayload<'a> {
    /// `λ / 2` trace-packed evaluation polynomials `h_j ∈ R_q` whose `0` and `d / 2` coefficients must vanish.
    pub packed_evaluations: &'a [AbdlopRingElement],
}

/// Success return value of [`IAbdlopCommitmentCapability::verify_trace_garbage_vanishing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyTraceGarbageVanishingSuccessReturn {
    /// Number of `2`-for-`1` trace-packed polynomial pairs `λ / 2` verified (`λ` total scalar evaluations).
    pub verified_pair_count: usize,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::verify_trace_garbage_vanishing`].
pub type VerifyTraceGarbageVanishingReturn =
    Result<VerifyTraceGarbageVanishingSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::derive_projection_stage_challenge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeriveProjectionStageChallengeParams {
    /// Enforced single execution count (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1`; `!= 1` is refused closed, `X31`).
    pub execution_count: usize,
    /// Target cyclotomic degree `d ∈ {256, 128}` governing projection dimension alignment.
    pub degree: CyclotomicDegree,
    /// Degree-aligned projection row count `N_{proj}` (`d..=MAX_PROJECTION_ROWS`).
    pub projection_rows: usize,
    /// Degree-aligned projected witness column count (`d..=MAX_PROJECTED_COLUMNS`).
    pub projected_columns: usize,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::derive_projection_stage_challenge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeriveProjectionStageChallengePayload<'a> {
    /// Non-empty protocol context domain tag `ctx` (`1..=MAX_DOMAIN_TAG_BYTE_LENGTH` bytes).
    pub context_tag: &'a [u8],
    /// Non-empty canonical statement encoding `x` (`1..=MAX_FIELD_FRAME_BYTES` bytes).
    pub statement_bytes: &'a [u8],
    /// Non-empty first-round commitment message `a_1` (`1..=MAX_FIELD_FRAME_BYTES` bytes).
    pub stage_message_bytes: &'a [u8],
}

/// Success return value of [`IAbdlopCommitmentCapability::derive_projection_stage_challenge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeriveProjectionStageChallengeSuccessReturn {
    /// Stage-1 `64`-byte `cSHAKE256-512` QROM chaining digest `h_1` (`ProjectionStage`).
    pub chaining_digest: QromChainingDigest,
    /// `RO1`-derived `Bin_1` projection matrix `R^{(e)} ∈ {-1, 0, 1}^{projection_rows × projected_columns}`.
    pub projection_matrix: AbdlopProjectionMatrix,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::derive_projection_stage_challenge`].
pub type DeriveProjectionStageChallengeReturn =
    Result<DeriveProjectionStageChallengeSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::derive_aggregation_stage_challenge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeriveAggregationStageChallengeParams {
    /// Target validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
    /// Even `2`-for-`1` trace-packed garbage evaluation count `λ` (`MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA`).
    pub garbage_boost_lambda: usize,
    /// Number of constant-coefficient evaluation relations (`1..=MAX_EVALUATION_RELATIONS`).
    pub evaluation_count: usize,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::derive_aggregation_stage_challenge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeriveAggregationStageChallengePayload<'a> {
    /// Preceding `ProjectionStage` `64`-byte `cSHAKE256-512` chaining digest `h_1`.
    pub previous_digest: &'a QromChainingDigest,
    /// Non-empty second-round projection message `a_2` (`1..=MAX_FIELD_FRAME_BYTES` bytes).
    pub stage_message_bytes: &'a [u8],
}

/// Success return value of [`IAbdlopCommitmentCapability::derive_aggregation_stage_challenge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeriveAggregationStageChallengeSuccessReturn {
    /// Stage-2 `64`-byte `cSHAKE256-512` QROM chaining digest `h_2` (`AggregationStage`).
    pub chaining_digest: QromChainingDigest,
    /// `RO2`-derived `Z_q` scalar matrix `Γ ∈ [0, q)^{λ × evaluation_count}`.
    pub aggregation_scalars: Vec<Vec<u128>>,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::derive_aggregation_stage_challenge`].
pub type DeriveAggregationStageChallengeReturn =
    Result<DeriveAggregationStageChallengeSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::derive_batching_stage_challenge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeriveBatchingStageChallengeParams {
    /// Target validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
    /// Number of full-ring quadratic relations to batch (`1..=MAX_BATCHED_QUADRATIC_RELATIONS`).
    pub quadratic_count: usize,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::derive_batching_stage_challenge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeriveBatchingStageChallengePayload<'a> {
    /// Preceding `AggregationStage` `64`-byte `cSHAKE256-512` chaining digest `h_2`.
    pub previous_digest: &'a QromChainingDigest,
    /// Non-empty third-round trace-garbage message `a_3` (`1..=MAX_FIELD_FRAME_BYTES` bytes).
    pub stage_message_bytes: &'a [u8],
}

/// Success return value of [`IAbdlopCommitmentCapability::derive_batching_stage_challenge`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct DeriveBatchingStageChallengeSuccessReturn {
    /// Stage-3 `64`-byte `cSHAKE256-512` QROM chaining digest `h_3` (`BatchingStage`).
    pub chaining_digest: QromChainingDigest,
    /// `RO3`-derived uniform `R_q` quadratic batching weights `μ_1..μ_K`.
    pub batching_weights: Vec<AbdlopRingElement>,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::derive_batching_stage_challenge`].
pub type DeriveBatchingStageChallengeReturn =
    Result<DeriveBatchingStageChallengeSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::derive_challenge_stage_symmetric`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeriveChallengeStageSymmetricParams {
    /// Target validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
    /// Challenge infinity bound `κ_c` (`1..=MAX_CHALLENGE_KAPPA`, `2 * κ_c < smallest_prime_factor`).
    pub challenge_kappa: u64,
    /// Lemma 2.15 challenge operator-norm bound `η` (`1..=MAX_CHALLENGE_ETA`).
    pub challenge_eta: u64,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::derive_challenge_stage_symmetric`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeriveChallengeStageSymmetricPayload<'a> {
    /// Preceding `BatchingStage` `64`-byte `cSHAKE256-512` chaining digest `h_3`.
    pub previous_digest: &'a QromChainingDigest,
    /// Non-empty fourth-round masked-commitment/garbage message `a_4` (`1..=MAX_FIELD_FRAME_BYTES` bytes).
    pub stage_message_bytes: &'a [u8],
}

/// Success return value of [`IAbdlopCommitmentCapability::derive_challenge_stage_symmetric`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct DeriveChallengeStageSymmetricSuccessReturn {
    /// Stage-4 `64`-byte `cSHAKE256-512` QROM chaining digest `h_4` (`ChallengeStage`).
    pub chaining_digest: QromChainingDigest,
    /// `RO4`-derived validated `σ_{-1}`-symmetric challenge `c ∈ S^{σ_{-1}}_{κ_c}`.
    pub challenge: AbdlopSymmetricChallenge,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::derive_challenge_stage_symmetric`].
pub type DeriveChallengeStageSymmetricReturn =
    Result<DeriveChallengeStageSymmetricSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::validate_symmetric_challenge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateSymmetricChallengeParams {
    /// Target validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
    /// Challenge infinity bound `κ_c` (`1..=MAX_CHALLENGE_KAPPA`, `2 * κ_c < smallest_prime_factor`).
    pub challenge_kappa: u64,
    /// Lemma 2.15 challenge operator-norm bound `η` (`1..=MAX_CHALLENGE_ETA`).
    pub challenge_eta: u64,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::validate_symmetric_challenge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateSymmetricChallengePayload<'a> {
    /// Candidate signed challenge polynomial `c` to check for `[-κ_c, κ_c]` amplitude, `σ_{-1}(c) == c`, and `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= η^{64}`.
    pub candidate: &'a SignedPolynomial,
}

/// Success return value of [`IAbdlopCommitmentCapability::validate_symmetric_challenge`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ValidateSymmetricChallengeSuccessReturn {
    /// Validated `σ_{-1}`-symmetric challenge and its `R_q` embedding.
    pub challenge: AbdlopSymmetricChallenge,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::validate_symmetric_challenge`].
pub type ValidateSymmetricChallengeReturn =
    Result<ValidateSymmetricChallengeSuccessReturn, AbdlopCommitmentError>;

/// Cohesive thread-safe algebraic-capability trait for `ABDLOP` module commitments, compression/hinting,
/// pure-integer constant-time rejection sampling, exact (`c_bar = 1, α_slack = 1`) binary-decomposition `L2`
/// norm gadgets, `Bin_1` approximate-range projections, `2`-for-`1` `σ_{-1}`-trace garbage packing, and
/// `E84` `512`-bit `cSHAKE256-512` round-chained QROM Fiat–Shamir transcripts.
pub trait IAbdlopCommitmentCapability: Send + Sync {
    /// Expands public `ABDLOP` matrices `(A_1, A'_2, B_1)` from a `32`-byte seed and domain tag with precomputed NTT forms.
    fn expand_public_matrix(
        &self,
        params: ExpandPublicMatrixParams,
        payload: ExpandPublicMatrixPayload<'_>,
    ) -> ExpandPublicMatrixReturn;

    /// Deterministically samples short randomness `s_2` and Gaussian masking vectors `(y_1, y_2, y^{(e)})` under distinct role tags.
    fn sample_abdlop_randomness_and_masks(
        &self,
        params: SampleAbdlopMasksParams,
        payload: SampleAbdlopMasksPayload<'_>,
    ) -> SampleAbdlopMasksReturn;

    /// Evaluates `ABDLOP` commitments `(t_{A,1}, t_B)` and zeroize-on-drop `AbdlopCommitmentOpening` (`Power2Round_q` when `d_cut_bits > 0`).
    fn commit_messages(
        &self,
        params: CommitMessagesParams,
        payload: CommitMessagesPayload<'_>,
    ) -> CommitMessagesReturn;

    /// Evaluates first-round masked commitment `w = A_1 y_1 + A'_2 y_{2,1} + y_{2,2} mod q` (`Decompose_q` when `gamma_cut > 0`).
    fn compute_masked_commitment_round(
        &self,
        params: ComputeMaskedRoundParams,
        payload: ComputeMaskedRoundPayload<'_>,
    ) -> ComputeMaskedRoundReturn;

    /// Evaluates pure-integer constant-time fixed-point rejection sampling (`StandardRej1`, `OneTimeSignRej2`, or `BimodalRej0`).
    fn evaluate_rejection_sample(
        &self,
        params: EvaluateRejectionSampleParams,
        payload: EvaluateRejectionSamplePayload<'_>,
    ) -> EvaluateRejectionSampleReturn;

    /// Computes masked opening responses `(z_1, z_2)` with `MakeGHint_q` half-open `(-m/2, m/2]` compression hints when `gamma_cut > 0`.
    fn compute_opening_response(
        &self,
        params: ComputeOpeningResponseParams,
        payload: ComputeOpeningResponsePayload<'_>,
    ) -> ComputeOpeningResponseReturn;

    /// Verifies `ABDLOP` opening response structural bounds, hint range `(-m/2, m/2]`, `L2` norms, and linear/`UseGHint_q` equations.
    fn verify_opening_relation(
        &self,
        params: VerifyOpeningRelationParams,
        payload: VerifyOpeningRelationPayload<'_>,
    ) -> VerifyOpeningRelationReturn;

    /// Serializes a public `AbdlopCommitment` deterministically into a `BS33` `LittleEndianU64Coeffs` `FieldFrame`.
    fn encode_commitment_frame(
        &self,
        params: EncodeCommitmentFrameParams,
        payload: EncodeCommitmentFramePayload<'_>,
    ) -> EncodeCommitmentFrameReturn;

    /// Decodes and validates an untrusted `FieldFrame` wire payload into a canonical `AbdlopCommitment`.
    fn decode_commitment_frame(
        &self,
        params: DecodeCommitmentFrameParams,
        payload: DecodeCommitmentFramePayload<'_>,
    ) -> DecodeCommitmentFrameReturn;

    /// Computes the `σ_{-1}`-conjugate inner product `T(lhs, rhs) = ∑_k σ_{-1}(lhs_k) * rhs_k mod q` (`E77` Lemma 2.4).
    fn conjugate_inner_product(
        &self,
        params: ConjugateInnerProductParams,
        payload: ConjugateInnerProductPayload<'_>,
    ) -> ConjugateInnerProductReturn;

    /// Decomposes exact (`c_bar = 1, α_slack = 1`) non-negative slack `β_i^2 - ‖w_i‖_2^2` into binary `x_i ∈ {0, 1}^d` and `p_i ∈ R_q` (`X29`).
    fn decompose_exact_l2_norm_slack(
        &self,
        params: DecomposeExactL2NormSlackParams,
        payload: DecomposeExactL2NormSlackPayload<'_>,
    ) -> DecomposeExactL2NormSlackReturn;

    /// Evaluates exact binary residual `T(x', x' - 1_d) mod q` and per-claim `L2` residuals `T(w_i, w_i) + T(p_i, x_i) - β_i^2 mod q`.
    fn evaluate_exact_norm_residuals(
        &self,
        params: EvaluateExactNormResidualsParams,
        payload: EvaluateExactNormResidualsPayload<'_>,
    ) -> EvaluateExactNormResidualsReturn;

    /// Computes bimodal `Bin_1` approximate-range projection `z^{(e)} = b^{(e)} * R^{(e)} * e^{(e)} + y^{(e)}` under `BimodalRej0`.
    fn project_approximate_range(
        &self,
        params: ProjectApproximateRangeParams,
        payload: ProjectApproximateRangePayload<'_>,
    ) -> ProjectApproximateRangeReturn;

    /// Verifies exact integer `‖z^{(e)}‖_2^2 <= max_projection_l2_squared` for wrap-free integer lifting.
    fn verify_approximate_range_bound(
        &self,
        params: VerifyApproximateRangeBoundParams,
        payload: VerifyApproximateRangeBoundPayload<'_>,
    ) -> VerifyApproximateRangeBoundReturn;

    /// Evaluates `2`-for-`1` `σ_{-1}`-trace packing `h_j = g_j + Tr(a^{(j)}) + X^{d/2} * Tr(b^{(j)}) mod q` (`E77` Lemma 4.7).
    fn pack_trace_garbage_evaluations(
        &self,
        params: PackTraceGarbageEvaluationsParams,
        payload: PackTraceGarbageEvaluationsPayload<'_>,
    ) -> PackTraceGarbageEvaluationsReturn;

    /// Verifies that every `2`-for-`1` trace-packed evaluation polynomial `h_j` vanishes at indices `0` and `d / 2` modulo `q`.
    fn verify_trace_garbage_vanishing(
        &self,
        params: VerifyTraceGarbageVanishingParams,
        payload: VerifyTraceGarbageVanishingPayload<'_>,
    ) -> VerifyTraceGarbageVanishingReturn;

    /// Derives `E84` Stage-1 `cSHAKE256-512` chaining digest `h_1` and `RO1` `Bin_1` `AbdlopProjectionMatrix` (`execution_count == 1`, `CR-11`, `X31`).
    fn derive_projection_stage_challenge(
        &self,
        params: DeriveProjectionStageChallengeParams,
        payload: DeriveProjectionStageChallengePayload<'_>,
    ) -> DeriveProjectionStageChallengeReturn;

    /// Derives `E84` Stage-2 `cSHAKE256-512` chaining digest `h_2` (`ProjectionStage → AggregationStage`) and `RO2` `Γ ∈ Z_q^{λ × N}`.
    fn derive_aggregation_stage_challenge(
        &self,
        params: DeriveAggregationStageChallengeParams,
        payload: DeriveAggregationStageChallengePayload<'_>,
    ) -> DeriveAggregationStageChallengeReturn;

    /// Derives `E84` Stage-3 `cSHAKE256-512` chaining digest `h_3` (`AggregationStage → BatchingStage`) and `RO3` `μ_1..μ_K ∈ R_q`.
    fn derive_batching_stage_challenge(
        &self,
        params: DeriveBatchingStageChallengeParams,
        payload: DeriveBatchingStageChallengePayload<'_>,
    ) -> DeriveBatchingStageChallengeReturn;

    /// Derives `E84` Stage-4 `cSHAKE256-512` chaining digest `h_4` (`BatchingStage → ChallengeStage`) and `RO4` `c ∈ S^{σ_{-1}}_{κ_c}`.
    fn derive_challenge_stage_symmetric(
        &self,
        params: DeriveChallengeStageSymmetricParams,
        payload: DeriveChallengeStageSymmetricPayload<'_>,
    ) -> DeriveChallengeStageSymmetricReturn;

    /// Validates degree, `[-κ_c, κ_c]` amplitude, `σ_{-1}(c) == c` symmetry, and exact multi-limb `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= η^{64}`.
    fn validate_symmetric_challenge(
        &self,
        params: ValidateSymmetricChallengeParams,
        payload: ValidateSymmetricChallengePayload<'_>,
    ) -> ValidateSymmetricChallengeReturn;
}
