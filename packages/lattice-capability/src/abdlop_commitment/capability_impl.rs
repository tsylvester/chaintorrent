//! Cohesive [`super::IAbdlopCommitmentCapability`] trait implementation delegating all `21` fixed-3-arity algebraic
//! methods to [`super::AbdlopCommitmentEngine`].

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::ILatticeRingCapability;

use super::interface::AbdlopCommitmentEngine;
use super::interface_gadget_fs::{
    ConjugateInnerProductParams, ConjugateInnerProductPayload, ConjugateInnerProductReturn,
    DecomposeExactL2NormSlackParams, DecomposeExactL2NormSlackPayload,
    DecomposeExactL2NormSlackReturn, DeriveAggregationStageChallengeParams,
    DeriveAggregationStageChallengePayload, DeriveAggregationStageChallengeReturn,
    DeriveBatchingStageChallengeParams, DeriveBatchingStageChallengePayload,
    DeriveBatchingStageChallengeReturn, DeriveChallengeStageSymmetricParams,
    DeriveChallengeStageSymmetricPayload, DeriveChallengeStageSymmetricReturn,
    DeriveProjectionStageChallengeParams, DeriveProjectionStageChallengePayload,
    DeriveProjectionStageChallengeReturn, EvaluateExactNormResidualsParams,
    EvaluateExactNormResidualsPayload, EvaluateExactNormResidualsReturn,
    IAbdlopCommitmentCapability, PackTraceGarbageEvaluationsParams,
    PackTraceGarbageEvaluationsPayload, PackTraceGarbageEvaluationsReturn,
    ProjectApproximateRangeParams, ProjectApproximateRangePayload, ProjectApproximateRangeReturn,
    ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
    ValidateSymmetricChallengeReturn, VerifyApproximateRangeBoundParams,
    VerifyApproximateRangeBoundPayload, VerifyApproximateRangeBoundReturn,
    VerifyTraceGarbageVanishingParams, VerifyTraceGarbageVanishingPayload,
    VerifyTraceGarbageVanishingReturn,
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

impl<R: ILatticeRingCapability, G: IDiscreteGaussianCapability> IAbdlopCommitmentCapability
    for AbdlopCommitmentEngine<R, G>
{
    fn expand_public_matrix(
        &self,
        params: ExpandPublicMatrixParams,
        payload: ExpandPublicMatrixPayload<'_>,
    ) -> ExpandPublicMatrixReturn {
        self.expand_public_matrix_impl(params, payload)
    }

    fn sample_abdlop_randomness_and_masks(
        &self,
        params: SampleAbdlopMasksParams,
        payload: SampleAbdlopMasksPayload<'_>,
    ) -> SampleAbdlopMasksReturn {
        self.sample_abdlop_randomness_and_masks_impl(params, payload)
    }

    fn commit_messages(
        &self,
        params: CommitMessagesParams,
        payload: CommitMessagesPayload<'_>,
    ) -> CommitMessagesReturn {
        self.commit_messages_impl(params, payload)
    }

    fn compute_masked_commitment_round(
        &self,
        params: ComputeMaskedRoundParams,
        payload: ComputeMaskedRoundPayload<'_>,
    ) -> ComputeMaskedRoundReturn {
        self.compute_masked_commitment_round_impl(params, payload)
    }

    fn evaluate_rejection_sample(
        &self,
        params: EvaluateRejectionSampleParams,
        payload: EvaluateRejectionSamplePayload<'_>,
    ) -> EvaluateRejectionSampleReturn {
        self.evaluate_rejection_sample_impl(params, payload)
    }

    fn compute_opening_response(
        &self,
        params: ComputeOpeningResponseParams,
        payload: ComputeOpeningResponsePayload<'_>,
    ) -> ComputeOpeningResponseReturn {
        self.compute_opening_response_impl(params, payload)
    }

    fn verify_opening_relation(
        &self,
        params: VerifyOpeningRelationParams,
        payload: VerifyOpeningRelationPayload<'_>,
    ) -> VerifyOpeningRelationReturn {
        self.verify_opening_relation_impl(params, payload)
    }

    fn encode_commitment_frame(
        &self,
        params: EncodeCommitmentFrameParams,
        payload: EncodeCommitmentFramePayload<'_>,
    ) -> EncodeCommitmentFrameReturn {
        self.encode_commitment_frame_impl(params, payload)
    }

    fn decode_commitment_frame(
        &self,
        params: DecodeCommitmentFrameParams,
        payload: DecodeCommitmentFramePayload<'_>,
    ) -> DecodeCommitmentFrameReturn {
        self.decode_commitment_frame_impl(params, payload)
    }

    fn conjugate_inner_product(
        &self,
        params: ConjugateInnerProductParams,
        payload: ConjugateInnerProductPayload<'_>,
    ) -> ConjugateInnerProductReturn {
        self.conjugate_inner_product_impl(params, payload)
    }

    fn decompose_exact_l2_norm_slack(
        &self,
        params: DecomposeExactL2NormSlackParams,
        payload: DecomposeExactL2NormSlackPayload<'_>,
    ) -> DecomposeExactL2NormSlackReturn {
        self.decompose_exact_l2_norm_slack_impl(params, payload)
    }

    fn evaluate_exact_norm_residuals(
        &self,
        params: EvaluateExactNormResidualsParams,
        payload: EvaluateExactNormResidualsPayload<'_>,
    ) -> EvaluateExactNormResidualsReturn {
        self.evaluate_exact_norm_residuals_impl(params, payload)
    }

    fn project_approximate_range(
        &self,
        params: ProjectApproximateRangeParams,
        payload: ProjectApproximateRangePayload<'_>,
    ) -> ProjectApproximateRangeReturn {
        self.project_approximate_range_impl(params, payload)
    }

    fn verify_approximate_range_bound(
        &self,
        params: VerifyApproximateRangeBoundParams,
        payload: VerifyApproximateRangeBoundPayload<'_>,
    ) -> VerifyApproximateRangeBoundReturn {
        self.verify_approximate_range_bound_impl(params, payload)
    }

    fn pack_trace_garbage_evaluations(
        &self,
        params: PackTraceGarbageEvaluationsParams,
        payload: PackTraceGarbageEvaluationsPayload<'_>,
    ) -> PackTraceGarbageEvaluationsReturn {
        self.pack_trace_garbage_evaluations_impl(params, payload)
    }

    fn verify_trace_garbage_vanishing(
        &self,
        params: VerifyTraceGarbageVanishingParams,
        payload: VerifyTraceGarbageVanishingPayload<'_>,
    ) -> VerifyTraceGarbageVanishingReturn {
        self.verify_trace_garbage_vanishing_impl(params, payload)
    }

    fn derive_projection_stage_challenge(
        &self,
        params: DeriveProjectionStageChallengeParams,
        payload: DeriveProjectionStageChallengePayload<'_>,
    ) -> DeriveProjectionStageChallengeReturn {
        self.derive_projection_stage_challenge_impl(params, payload)
    }

    fn derive_aggregation_stage_challenge(
        &self,
        params: DeriveAggregationStageChallengeParams,
        payload: DeriveAggregationStageChallengePayload<'_>,
    ) -> DeriveAggregationStageChallengeReturn {
        self.derive_aggregation_stage_challenge_impl(params, payload)
    }

    fn derive_batching_stage_challenge(
        &self,
        params: DeriveBatchingStageChallengeParams,
        payload: DeriveBatchingStageChallengePayload<'_>,
    ) -> DeriveBatchingStageChallengeReturn {
        self.derive_batching_stage_challenge_impl(params, payload)
    }

    fn derive_challenge_stage_symmetric(
        &self,
        params: DeriveChallengeStageSymmetricParams,
        payload: DeriveChallengeStageSymmetricPayload<'_>,
    ) -> DeriveChallengeStageSymmetricReturn {
        self.derive_challenge_stage_symmetric_impl(params, payload)
    }

    fn validate_symmetric_challenge(
        &self,
        params: ValidateSymmetricChallengeParams,
        payload: ValidateSymmetricChallengePayload<'_>,
    ) -> ValidateSymmetricChallengeReturn {
        self.validate_symmetric_challenge_impl(params, payload)
    }
}
