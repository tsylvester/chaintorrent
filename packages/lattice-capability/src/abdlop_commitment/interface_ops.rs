//! Parameter, payload, and return types for `ABDLOP` public-matrix expansion, randomness/mask sampling, commitment,
//! masked-round evaluation, rejection sampling, opening response, opening verification, and `FieldFrame` framing.

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::discrete_gaussian::GaussianWidth;
use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

use super::interface::{
    ABDLOP_MATRIX_SEED_BYTES, AbdlopCommitment, AbdlopCommitmentError, AbdlopCommitmentOpening,
    AbdlopMaskedRound, AbdlopOpeningResponse, AbdlopParameterSet, AbdlopPublicMatrix,
    AbdlopRingElement, AbdlopSampledMasks, AbdlopSymmetricChallenge, RejectionSamplingMode,
};
#[cfg(doc)]
use super::interface_gadget_fs::IAbdlopCommitmentCapability;

/// Parameters slot for [`IAbdlopCommitmentCapability::expand_public_matrix`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandPublicMatrixParams {
    /// Governing validated `ABDLOP` parameter set.
    pub abdlop: AbdlopParameterSet,
    /// Public `32`-byte matrix expansion seed.
    pub matrix_seed: [u8; ABDLOP_MATRIX_SEED_BYTES],
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::expand_public_matrix`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpandPublicMatrixPayload<'a> {
    /// Non-empty caller domain-separation tag (`1..=MAX_DOMAIN_TAG_BYTE_LENGTH` bytes).
    pub domain_tag: &'a [u8],
}

/// Success return value of [`IAbdlopCommitmentCapability::expand_public_matrix`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ExpandPublicMatrixSuccessReturn {
    /// Deterministically expanded public matrix `(A_1, A'_2, B_1)` with precomputed NTT forms.
    pub matrix: AbdlopPublicMatrix,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::expand_public_matrix`].
pub type ExpandPublicMatrixReturn = Result<ExpandPublicMatrixSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::sample_abdlop_randomness_and_masks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleAbdlopMasksParams {
    /// Governing validated `ABDLOP` parameter set.
    pub abdlop: AbdlopParameterSet,
    /// Monotonic public stream counter domain-separating sequential trials.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::sample_abdlop_randomness_and_masks`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleAbdlopMasksPayload<'a> {
    /// Borrowed `SecretWrapper` seed (`MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH` bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=MAX_DOMAIN_TAG_BYTE_LENGTH` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IAbdlopCommitmentCapability::sample_abdlop_randomness_and_masks`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct SampleAbdlopMasksSuccessReturn {
    /// Zeroize-on-drop container holding `(s_2, y_1, y_2, y^{(e)})`.
    pub masks: AbdlopSampledMasks,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::sample_abdlop_randomness_and_masks`].
pub type SampleAbdlopMasksReturn = Result<SampleAbdlopMasksSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::commit_messages`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitMessagesParams {
    /// Governing validated `ABDLOP` parameter set.
    pub abdlop: AbdlopParameterSet,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::commit_messages`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct CommitMessagesPayload<'a> {
    /// Public `ABDLOP` commitment matrix `(A_1, A'_2, B_1)`.
    pub matrix: &'a AbdlopPublicMatrix,
    /// Short Ajtai witness vector `s_1 ∈ R^{m_1}`.
    pub ajtai_witness_s1: &'a [SignedPolynomial],
    /// Unbounded BDLOP message vector `m ∈ R_q^ℓ`.
    pub bdlop_message_m: &'a [AbdlopRingElement],
    /// Short commitment randomness vector `s_2 ∈ [-ν, ν]^{m_2 * d}`.
    pub randomness_s2: &'a [SignedPolynomial],
}

/// Success return value of [`IAbdlopCommitmentCapability::commit_messages`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct CommitMessagesSuccessReturn {
    /// Public commitment `(t_{A,1}, t_B)`.
    pub commitment: AbdlopCommitment,
    /// Zeroize-on-drop secret commitment opening `(s_1, m, s_2, t_{A,2})`.
    pub opening: AbdlopCommitmentOpening,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::commit_messages`].
pub type CommitMessagesReturn = Result<CommitMessagesSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::compute_masked_commitment_round`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeMaskedRoundParams {
    /// Governing validated `ABDLOP` parameter set.
    pub abdlop: AbdlopParameterSet,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::compute_masked_commitment_round`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct ComputeMaskedRoundPayload<'a> {
    /// Public `ABDLOP` commitment matrix `(A_1, A'_2, B_1)`.
    pub matrix: &'a AbdlopPublicMatrix,
    /// Ajtai witness masking vector `y_1 ∈ R^{m_1}`.
    pub mask_y1: &'a [SignedPolynomial],
    /// Commitment randomness masking vector `y_2 ∈ R^{m_2}`.
    pub mask_y2: &'a [SignedPolynomial],
}

/// Success return value of [`IAbdlopCommitmentCapability::compute_masked_commitment_round`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ComputeMaskedRoundSuccessReturn {
    /// Zeroize-on-drop masked round holding public `w_1` (or full `w`) and secret `w_0`.
    pub masked_round: AbdlopMaskedRound,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::compute_masked_commitment_round`].
pub type ComputeMaskedRoundReturn = Result<ComputeMaskedRoundSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::evaluate_rejection_sample`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EvaluateRejectionSampleParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}` across `response_z` and `shifted_secret_v`.
    pub degree: CyclotomicDegree,
    /// Closed `E77` §2.6 rejection-sampling mode (`StandardRej1`, `OneTimeSignRej2`, or `BimodalRej0`).
    pub mode: RejectionSamplingMode,
    /// Validated rational Gaussian masking standard deviation `σ`.
    pub width: GaussianWidth,
    /// Monotonic public stream counter domain-separating sequential rejection draws.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::evaluate_rejection_sample`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct EvaluateRejectionSamplePayload<'a> {
    /// Borrowed `SecretWrapper` seed (`MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH` bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=MAX_DOMAIN_TAG_BYTE_LENGTH` bytes).
    pub domain_tag: &'a [u8],
    /// Candidate masked response vector `z = y + v`.
    pub response_z: &'a [SignedPolynomial],
    /// Shifted secret vector `v` (`c * s` or `b^{(e)} * R^{(e)} * e^{(e)}`).
    pub shifted_secret_v: &'a [SignedPolynomial],
}

/// Success return value of [`IAbdlopCommitmentCapability::evaluate_rejection_sample`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EvaluateRejectionSampleSuccessReturn {
    /// Confirmed `RejectionSamplingMode` whose constant-time fixed-point threshold check accepted `response_z`.
    pub mode: RejectionSamplingMode,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::evaluate_rejection_sample`].
pub type EvaluateRejectionSampleReturn =
    Result<EvaluateRejectionSampleSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::compute_opening_response`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeOpeningResponseParams {
    /// Governing validated `ABDLOP` parameter set.
    pub abdlop: AbdlopParameterSet,
    /// Rejection-sampling mode for `s_2` (`StandardRej1` or `OneTimeSignRej2`; `BimodalRej0` is refused).
    pub s2_rejection_mode: RejectionSamplingMode,
    /// Monotonic public stream counter domain-separating rejection-sampling trials.
    pub stream_counter: u64,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::compute_opening_response`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct ComputeOpeningResponsePayload<'a> {
    /// Borrowed `SecretWrapper` seed driving constant-time `z_1` and `z_2` rejection thresholds.
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=MAX_DOMAIN_TAG_BYTE_LENGTH` bytes).
    pub domain_tag: &'a [u8],
    /// Secret commitment opening `(s_1, m, s_2, t_{A,2})`.
    pub opening: &'a AbdlopCommitmentOpening,
    /// Masked commitment round `(w_1` or `w`, `w_0)`.
    pub masked_round: &'a AbdlopMaskedRound,
    /// Ajtai witness masking vector `y_1 ∈ R^{m_1}`.
    pub mask_y1: &'a [SignedPolynomial],
    /// Randomness masking vector `y_2 ∈ R^{m_2}`.
    pub mask_y2: &'a [SignedPolynomial],
    /// Validated `σ_{-1}`-symmetric challenge `c ∈ S^{σ_{-1}}_{κ_c}`.
    pub challenge: &'a AbdlopSymmetricChallenge,
}

/// Success return value of [`IAbdlopCommitmentCapability::compute_opening_response`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeOpeningResponseSuccessReturn {
    /// Accepted public opening response `(z_1, z_2` or `z_{2,1}`, `compression_hints)`.
    pub response: AbdlopOpeningResponse,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::compute_opening_response`].
pub type ComputeOpeningResponseReturn =
    Result<ComputeOpeningResponseSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::verify_opening_relation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyOpeningRelationParams {
    /// Governing validated `ABDLOP` parameter set.
    pub abdlop: AbdlopParameterSet,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::verify_opening_relation`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct VerifyOpeningRelationPayload<'a> {
    /// Public `ABDLOP` commitment matrix `(A_1, A'_2, B_1)`.
    pub matrix: &'a AbdlopPublicMatrix,
    /// Public commitment `(t_{A,1}, t_B)`.
    pub commitment: &'a AbdlopCommitment,
    /// Public masked round `w_1` (`gamma_cut > 0`) or full `w` (`gamma_cut == 0`).
    pub w_high_or_full: &'a [AbdlopRingElement],
    /// Public opening response `(z_1, z_2` or `z_{2,1}`, `compression_hints)`.
    pub response: &'a AbdlopOpeningResponse,
    /// Validated `σ_{-1}`-symmetric challenge `c ∈ S^{σ_{-1}}_{κ_c}`.
    pub challenge: &'a AbdlopSymmetricChallenge,
}

/// Success return value of [`IAbdlopCommitmentCapability::verify_opening_relation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyOpeningRelationSuccessReturn {
    /// Number of Ajtai commitment rows `n` verified against the linear or `UseGHint_q` equation.
    pub verified_ajtai_rows: usize,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::verify_opening_relation`].
pub type VerifyOpeningRelationReturn =
    Result<VerifyOpeningRelationSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::encode_commitment_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeCommitmentFrameParams {
    /// Governing validated `ABDLOP` parameter set.
    pub abdlop: AbdlopParameterSet,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::encode_commitment_frame`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct EncodeCommitmentFramePayload<'a> {
    /// Public commitment `(t_{A,1}, t_B)` to serialize canonically as a `BS33` `FieldFrame`.
    pub commitment: &'a AbdlopCommitment,
}

/// Success return value of [`IAbdlopCommitmentCapability::encode_commitment_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeCommitmentFrameSuccessReturn {
    /// Canonical deterministic `FieldFrameCodec` wire bytes for `payload.commitment`.
    pub encoded_bytes: Vec<u8>,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::encode_commitment_frame`].
pub type EncodeCommitmentFrameReturn =
    Result<EncodeCommitmentFrameSuccessReturn, AbdlopCommitmentError>;

/// Parameters slot for [`IAbdlopCommitmentCapability::decode_commitment_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeCommitmentFrameParams {
    /// Governing validated `ABDLOP` parameter set expected by the decoded frame.
    pub abdlop: AbdlopParameterSet,
}

/// Borrowed payload slot for [`IAbdlopCommitmentCapability::decode_commitment_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeCommitmentFramePayload<'a> {
    /// Candidate `FieldFrameCodec` wire bytes to decode and validate against `params.abdlop`.
    pub encoded_bytes: &'a [u8],
}

/// Success return value of [`IAbdlopCommitmentCapability::decode_commitment_frame`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct DecodeCommitmentFrameSuccessReturn {
    /// Reconstructed canonical `ABDLOP` commitment `(t_{A,1}, t_B)`.
    pub commitment: AbdlopCommitment,
}

/// Two-arm return type for [`IAbdlopCommitmentCapability::decode_commitment_frame`].
pub type DecodeCommitmentFrameReturn =
    Result<DecodeCommitmentFrameSuccessReturn, AbdlopCommitmentError>;
