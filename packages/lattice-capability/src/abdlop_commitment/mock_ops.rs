//! Reusable `test-support` `Overrides` structs and `build_*` builders for [`super::interface_ops`] method
//! `Params`, `Payload`, and `SuccessReturn` types.

#![allow(clippy::expect_used, clippy::too_many_arguments)]

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidth,
    GaussianWidthConstructorParamsOverrides, build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    CyclotomicDegree, LatticeRingEngineConstructorParamsOverrides, SignedPolynomial,
    build_lattice_ring_engine,
};

use super::interface::{
    ABDLOP_MATRIX_SEED_BYTES, AbdlopCommitment, AbdlopCommitmentOpening, AbdlopMaskedRound,
    AbdlopOpeningResponse, AbdlopParameterSet, AbdlopPublicMatrix, AbdlopRingElement,
    AbdlopSampledMasks, AbdlopSymmetricChallenge, RejectionSamplingMode,
};
use super::interface_ops::{
    CommitMessagesParams, CommitMessagesPayload, CommitMessagesSuccessReturn,
    ComputeMaskedRoundParams, ComputeMaskedRoundPayload, ComputeMaskedRoundSuccessReturn,
    ComputeOpeningResponseParams, ComputeOpeningResponsePayload,
    ComputeOpeningResponseSuccessReturn, DecodeCommitmentFrameParams, DecodeCommitmentFramePayload,
    DecodeCommitmentFrameSuccessReturn, EncodeCommitmentFrameParams, EncodeCommitmentFramePayload,
    EncodeCommitmentFrameSuccessReturn, EvaluateRejectionSampleParams,
    EvaluateRejectionSamplePayload, EvaluateRejectionSampleSuccessReturn, ExpandPublicMatrixParams,
    ExpandPublicMatrixPayload, ExpandPublicMatrixSuccessReturn, SampleAbdlopMasksParams,
    SampleAbdlopMasksPayload, SampleAbdlopMasksSuccessReturn, VerifyOpeningRelationParams,
    VerifyOpeningRelationPayload, VerifyOpeningRelationSuccessReturn,
};
use super::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopCommitmentOpeningOverrides,
    AbdlopCommitmentOverrides, AbdlopMaskedRoundOverrides, AbdlopOpeningResponseOverrides,
    AbdlopParameterSetConstructorParamsOverrides, AbdlopPublicMatrixOverrides,
    AbdlopSampledMasksOverrides, DEFAULT_ABDLOP_TEST_SEED, build_abdlop_commitment,
    build_abdlop_commitment_engine, build_abdlop_commitment_opening, build_abdlop_masked_round,
    build_abdlop_opening_response, build_abdlop_parameter_set, build_abdlop_public_matrix,
    build_abdlop_sampled_masks,
};

/// Optional field overrides for [`build_expand_public_matrix_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandPublicMatrixParamsOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
    /// Optional replacement `32`-byte `matrix_seed`.
    pub matrix_seed: Option<[u8; ABDLOP_MATRIX_SEED_BYTES]>,
}

/// Builds valid [`ExpandPublicMatrixParams`].
pub fn build_expand_public_matrix_params(
    overrides: ExpandPublicMatrixParamsOverrides,
) -> ExpandPublicMatrixParams {
    ExpandPublicMatrixParams {
        abdlop: overrides.abdlop.unwrap_or_else(|| {
            build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
        }),
        matrix_seed: overrides.matrix_seed.unwrap_or(DEFAULT_ABDLOP_TEST_SEED),
    }
}

/// Optional overrides for [`build_expand_public_matrix_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExpandPublicMatrixPayloadOverrides;

/// Builds valid [`ExpandPublicMatrixPayload`], handing borrowed `domain_tag` ahead of `overrides`.
pub fn build_expand_public_matrix_payload<'a>(
    domain_tag: &'a [u8],
    _overrides: ExpandPublicMatrixPayloadOverrides,
) -> ExpandPublicMatrixPayload<'a> {
    ExpandPublicMatrixPayload { domain_tag }
}

/// Optional field overrides for [`build_expand_public_matrix_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandPublicMatrixSuccessReturnOverrides {
    /// Optional replacement [`AbdlopPublicMatrix`].
    pub matrix: Option<AbdlopPublicMatrix>,
}

/// Builds valid [`ExpandPublicMatrixSuccessReturn`].
pub fn build_expand_public_matrix_success_return(
    overrides: ExpandPublicMatrixSuccessReturnOverrides,
) -> ExpandPublicMatrixSuccessReturn {
    ExpandPublicMatrixSuccessReturn {
        matrix: overrides
            .matrix
            .unwrap_or_else(|| build_abdlop_public_matrix(AbdlopPublicMatrixOverrides::default())),
    }
}

/// Optional field overrides for [`build_sample_abdlop_masks_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleAbdlopMasksParamsOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds valid [`SampleAbdlopMasksParams`].
pub fn build_sample_abdlop_masks_params(
    overrides: SampleAbdlopMasksParamsOverrides,
) -> SampleAbdlopMasksParams {
    SampleAbdlopMasksParams {
        abdlop: overrides.abdlop.unwrap_or_else(|| {
            build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
        }),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_abdlop_masks_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleAbdlopMasksPayloadOverrides;

/// Builds valid [`SampleAbdlopMasksPayload`], handing borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_abdlop_masks_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleAbdlopMasksPayloadOverrides,
) -> SampleAbdlopMasksPayload<'a> {
    SampleAbdlopMasksPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional field overrides for [`build_sample_abdlop_masks_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleAbdlopMasksSuccessReturnOverrides {
    /// Optional replacement [`AbdlopSampledMasks`].
    pub masks: Option<AbdlopSampledMasks>,
}

/// Builds valid [`SampleAbdlopMasksSuccessReturn`].
pub fn build_sample_abdlop_masks_success_return(
    overrides: SampleAbdlopMasksSuccessReturnOverrides,
) -> SampleAbdlopMasksSuccessReturn {
    SampleAbdlopMasksSuccessReturn {
        masks: overrides
            .masks
            .unwrap_or_else(|| build_abdlop_sampled_masks(AbdlopSampledMasksOverrides::default())),
    }
}

/// Optional field overrides for [`build_commit_messages_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommitMessagesParamsOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
}

/// Builds valid [`CommitMessagesParams`].
pub fn build_commit_messages_params(
    overrides: CommitMessagesParamsOverrides,
) -> CommitMessagesParams {
    CommitMessagesParams {
        abdlop: overrides.abdlop.unwrap_or_else(|| {
            build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_commit_messages_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CommitMessagesPayloadOverrides;

/// Builds valid [`CommitMessagesPayload`], handing borrowed matrix, witnesses, message, and randomness ahead of `overrides`.
pub fn build_commit_messages_payload<'a>(
    matrix: &'a AbdlopPublicMatrix,
    ajtai_witness_s1: &'a [SignedPolynomial],
    bdlop_message_m: &'a [AbdlopRingElement],
    randomness_s2: &'a [SignedPolynomial],
    _overrides: CommitMessagesPayloadOverrides,
) -> CommitMessagesPayload<'a> {
    CommitMessagesPayload {
        matrix,
        ajtai_witness_s1,
        bdlop_message_m,
        randomness_s2,
    }
}

/// Optional field overrides for [`build_commit_messages_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommitMessagesSuccessReturnOverrides {
    /// Optional replacement [`AbdlopCommitment`].
    pub commitment: Option<AbdlopCommitment>,
    /// Optional replacement [`AbdlopCommitmentOpening`].
    pub opening: Option<AbdlopCommitmentOpening>,
}

/// Builds valid [`CommitMessagesSuccessReturn`].
pub fn build_commit_messages_success_return(
    overrides: CommitMessagesSuccessReturnOverrides,
) -> CommitMessagesSuccessReturn {
    CommitMessagesSuccessReturn {
        commitment: overrides
            .commitment
            .unwrap_or_else(|| build_abdlop_commitment(AbdlopCommitmentOverrides::default())),
        opening: overrides.opening.unwrap_or_else(|| {
            build_abdlop_commitment_opening(AbdlopCommitmentOpeningOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_compute_masked_round_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComputeMaskedRoundParamsOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
}

/// Builds valid [`ComputeMaskedRoundParams`].
pub fn build_compute_masked_round_params(
    overrides: ComputeMaskedRoundParamsOverrides,
) -> ComputeMaskedRoundParams {
    ComputeMaskedRoundParams {
        abdlop: overrides.abdlop.unwrap_or_else(|| {
            build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_compute_masked_round_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ComputeMaskedRoundPayloadOverrides;

/// Builds valid [`ComputeMaskedRoundPayload`], handing borrowed `matrix`, `mask_y1`, and `mask_y2` in field order ahead of `overrides`.
pub fn build_compute_masked_round_payload<'a>(
    matrix: &'a AbdlopPublicMatrix,
    mask_y1: &'a [SignedPolynomial],
    mask_y2: &'a [SignedPolynomial],
    _overrides: ComputeMaskedRoundPayloadOverrides,
) -> ComputeMaskedRoundPayload<'a> {
    ComputeMaskedRoundPayload {
        matrix,
        mask_y1,
        mask_y2,
    }
}

/// Optional field overrides for [`build_compute_masked_round_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComputeMaskedRoundSuccessReturnOverrides {
    /// Optional replacement [`AbdlopMaskedRound`].
    pub masked_round: Option<AbdlopMaskedRound>,
}

/// Builds valid [`ComputeMaskedRoundSuccessReturn`].
pub fn build_compute_masked_round_success_return(
    overrides: ComputeMaskedRoundSuccessReturnOverrides,
) -> ComputeMaskedRoundSuccessReturn {
    ComputeMaskedRoundSuccessReturn {
        masked_round: overrides
            .masked_round
            .unwrap_or_else(|| build_abdlop_masked_round(AbdlopMaskedRoundOverrides::default())),
    }
}

/// Optional field overrides for [`build_evaluate_rejection_sample_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvaluateRejectionSampleParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `mode` (`StandardRej1` by default).
    pub mode: Option<RejectionSamplingMode>,
    /// Optional replacement `width`.
    pub width: Option<GaussianWidth>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds valid [`EvaluateRejectionSampleParams`].
pub fn build_evaluate_rejection_sample_params(
    overrides: EvaluateRejectionSampleParamsOverrides,
) -> EvaluateRejectionSampleParams {
    EvaluateRejectionSampleParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        mode: overrides
            .mode
            .unwrap_or(RejectionSamplingMode::StandardRej1),
        width: overrides.width.unwrap_or_else(|| {
            build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(4_096),
                denominator: Some(1),
            })
        }),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_evaluate_rejection_sample_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvaluateRejectionSamplePayloadOverrides;

/// Builds valid [`EvaluateRejectionSamplePayload`], handing borrowed `seed`, `domain_tag`, `response_z`, and `shifted_secret_v` in field order ahead of `overrides`.
pub fn build_evaluate_rejection_sample_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    response_z: &'a [SignedPolynomial],
    shifted_secret_v: &'a [SignedPolynomial],
    _overrides: EvaluateRejectionSamplePayloadOverrides,
) -> EvaluateRejectionSamplePayload<'a> {
    EvaluateRejectionSamplePayload {
        seed,
        domain_tag,
        response_z,
        shifted_secret_v,
    }
}

/// Optional field overrides for [`build_evaluate_rejection_sample_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvaluateRejectionSampleSuccessReturnOverrides {
    /// Optional replacement `mode` (`StandardRej1` by default).
    pub mode: Option<RejectionSamplingMode>,
}

/// Builds valid [`EvaluateRejectionSampleSuccessReturn`].
pub fn build_evaluate_rejection_sample_success_return(
    overrides: EvaluateRejectionSampleSuccessReturnOverrides,
) -> EvaluateRejectionSampleSuccessReturn {
    EvaluateRejectionSampleSuccessReturn {
        mode: overrides
            .mode
            .unwrap_or(RejectionSamplingMode::StandardRej1),
    }
}

/// Optional field overrides for [`build_compute_opening_response_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComputeOpeningResponseParamsOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
    /// Optional replacement `s2_rejection_mode` (`StandardRej1` by default).
    pub s2_rejection_mode: Option<RejectionSamplingMode>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds valid [`ComputeOpeningResponseParams`].
pub fn build_compute_opening_response_params(
    overrides: ComputeOpeningResponseParamsOverrides,
) -> ComputeOpeningResponseParams {
    ComputeOpeningResponseParams {
        abdlop: overrides.abdlop.unwrap_or_else(|| {
            build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
        }),
        s2_rejection_mode: overrides
            .s2_rejection_mode
            .unwrap_or(RejectionSamplingMode::StandardRej1),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_compute_opening_response_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ComputeOpeningResponsePayloadOverrides;

/// Builds valid [`ComputeOpeningResponsePayload`], handing all borrowed inputs in field order ahead of `overrides`.
pub fn build_compute_opening_response_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    opening: &'a AbdlopCommitmentOpening,
    masked_round: &'a AbdlopMaskedRound,
    mask_y1: &'a [SignedPolynomial],
    mask_y2: &'a [SignedPolynomial],
    challenge: &'a AbdlopSymmetricChallenge,
    _overrides: ComputeOpeningResponsePayloadOverrides,
) -> ComputeOpeningResponsePayload<'a> {
    ComputeOpeningResponsePayload {
        seed,
        domain_tag,
        opening,
        masked_round,
        mask_y1,
        mask_y2,
        challenge,
    }
}

/// Optional field overrides for [`build_compute_opening_response_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComputeOpeningResponseSuccessReturnOverrides {
    /// Optional replacement [`AbdlopOpeningResponse`].
    pub response: Option<AbdlopOpeningResponse>,
}

/// Builds valid [`ComputeOpeningResponseSuccessReturn`].
pub fn build_compute_opening_response_success_return(
    overrides: ComputeOpeningResponseSuccessReturnOverrides,
) -> ComputeOpeningResponseSuccessReturn {
    ComputeOpeningResponseSuccessReturn {
        response: overrides.response.unwrap_or_else(|| {
            build_abdlop_opening_response(AbdlopOpeningResponseOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_verify_opening_relation_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyOpeningRelationParamsOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
}

/// Builds valid [`VerifyOpeningRelationParams`].
pub fn build_verify_opening_relation_params(
    overrides: VerifyOpeningRelationParamsOverrides,
) -> VerifyOpeningRelationParams {
    VerifyOpeningRelationParams {
        abdlop: overrides.abdlop.unwrap_or_else(|| {
            build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_verify_opening_relation_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyOpeningRelationPayloadOverrides;

/// Builds valid [`VerifyOpeningRelationPayload`], handing all borrowed inputs in field order ahead of `overrides`.
pub fn build_verify_opening_relation_payload<'a>(
    matrix: &'a AbdlopPublicMatrix,
    commitment: &'a AbdlopCommitment,
    w_high_or_full: &'a [AbdlopRingElement],
    response: &'a AbdlopOpeningResponse,
    challenge: &'a AbdlopSymmetricChallenge,
    _overrides: VerifyOpeningRelationPayloadOverrides,
) -> VerifyOpeningRelationPayload<'a> {
    VerifyOpeningRelationPayload {
        matrix,
        commitment,
        w_high_or_full,
        response,
        challenge,
    }
}

/// Optional field overrides for [`build_verify_opening_relation_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyOpeningRelationSuccessReturnOverrides {
    /// Optional replacement `verified_ajtai_rows` (`2` by default).
    pub verified_ajtai_rows: Option<usize>,
}

/// Builds valid [`VerifyOpeningRelationSuccessReturn`].
pub fn build_verify_opening_relation_success_return(
    overrides: VerifyOpeningRelationSuccessReturnOverrides,
) -> VerifyOpeningRelationSuccessReturn {
    VerifyOpeningRelationSuccessReturn {
        verified_ajtai_rows: overrides.verified_ajtai_rows.unwrap_or(2),
    }
}

/// Optional field overrides for [`build_encode_commitment_frame_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeCommitmentFrameParamsOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
}

/// Builds valid [`EncodeCommitmentFrameParams`].
pub fn build_encode_commitment_frame_params(
    overrides: EncodeCommitmentFrameParamsOverrides,
) -> EncodeCommitmentFrameParams {
    EncodeCommitmentFrameParams {
        abdlop: overrides.abdlop.unwrap_or_else(|| {
            build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_encode_commitment_frame_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodeCommitmentFramePayloadOverrides;

/// Builds valid [`EncodeCommitmentFramePayload`], handing borrowed `commitment` ahead of `overrides`.
pub fn build_encode_commitment_frame_payload<'a>(
    commitment: &'a AbdlopCommitment,
    _overrides: EncodeCommitmentFramePayloadOverrides,
) -> EncodeCommitmentFramePayload<'a> {
    EncodeCommitmentFramePayload { commitment }
}

/// Optional field overrides for [`build_encode_commitment_frame_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeCommitmentFrameSuccessReturnOverrides {
    /// Optional replacement `encoded_bytes`.
    pub encoded_bytes: Option<Vec<u8>>,
}

/// Builds valid [`EncodeCommitmentFrameSuccessReturn`] using canonical encoded commitment bytes by default.
pub fn build_encode_commitment_frame_success_return(
    overrides: EncodeCommitmentFrameSuccessReturnOverrides,
) -> EncodeCommitmentFrameSuccessReturn {
    use super::interface_gadget_fs::IAbdlopCommitmentCapability;
    EncodeCommitmentFrameSuccessReturn {
        encoded_bytes: overrides.encoded_bytes.unwrap_or_else(|| {
            let abdlop =
                build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default());
            let commitment = build_abdlop_commitment(AbdlopCommitmentOverrides {
                abdlop: Some(abdlop.clone()),
                ..Default::default()
            });
            let engine = build_abdlop_commitment_engine(
                build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
                build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
                AbdlopCommitmentEngineConstructorParamsOverrides::default(),
            );
            engine
                .encode_commitment_frame(
                    EncodeCommitmentFrameParams { abdlop },
                    EncodeCommitmentFramePayload {
                        commitment: &commitment,
                    },
                )
                .expect("default commitment encodes canonically")
                .encoded_bytes
        }),
    }
}

/// Optional field overrides for [`build_decode_commitment_frame_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeCommitmentFrameParamsOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
}

/// Builds valid [`DecodeCommitmentFrameParams`].
pub fn build_decode_commitment_frame_params(
    overrides: DecodeCommitmentFrameParamsOverrides,
) -> DecodeCommitmentFrameParams {
    DecodeCommitmentFrameParams {
        abdlop: overrides.abdlop.unwrap_or_else(|| {
            build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_decode_commitment_frame_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeCommitmentFramePayloadOverrides;

/// Builds valid [`DecodeCommitmentFramePayload`], handing borrowed `encoded_bytes` ahead of `overrides`.
pub fn build_decode_commitment_frame_payload<'a>(
    encoded_bytes: &'a [u8],
    _overrides: DecodeCommitmentFramePayloadOverrides,
) -> DecodeCommitmentFramePayload<'a> {
    DecodeCommitmentFramePayload { encoded_bytes }
}

/// Optional field overrides for [`build_decode_commitment_frame_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeCommitmentFrameSuccessReturnOverrides {
    /// Optional replacement [`AbdlopCommitment`].
    pub commitment: Option<AbdlopCommitment>,
}

/// Builds valid [`DecodeCommitmentFrameSuccessReturn`].
pub fn build_decode_commitment_frame_success_return(
    overrides: DecodeCommitmentFrameSuccessReturnOverrides,
) -> DecodeCommitmentFrameSuccessReturn {
    DecodeCommitmentFrameSuccessReturn {
        commitment: overrides
            .commitment
            .unwrap_or_else(|| build_abdlop_commitment(AbdlopCommitmentOverrides::default())),
    }
}
