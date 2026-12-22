//! Public recovery bounds, closed identifiers, narrowed disposition and recovery subsets, refusal details, move-only unconsumed single-use input containers, and [`ClaimStageError`] surface for [`super`].

pub use super::interface_error::{
    ClaimStageError, ClaimStagePostEffectMemberErrorParams, ClaimStagePreEffectMemberErrorParams,
    ClaimStagePreEffectRefusalParams, ClaimStageSettledOrInFlightRefusalParams,
};
pub use super::interface_identifiers::{
    ClaimStageDisposition, ClaimStageDispositionAdmissionReturn, ClaimStageDispositionNarrowing,
    ClaimStageErrorDomain, ClaimStageErrorDomainAdmissionReturn, ClaimStageErrorIdentifierError,
    ClaimStageFailedCapability, ClaimStageFailedCapabilityAdmissionReturn,
    ClaimStagePostEffectDisposition, ClaimStagePostEffectDispositionAdmissionReturn,
    ClaimStagePostEffectMemberOutcome, ClaimStagePreEffectDisposition,
    ClaimStagePreEffectDispositionAdmissionReturn, ClaimStagePreEffectRecoveryAction,
    ClaimStagePreEffectRecoveryActionAdmissionReturn, ClaimStagePreEffectRefusalDetail,
    ClaimStageRecoveryAction, ClaimStageRecoveryActionAdmissionReturn, ClaimStageRefusalDetail,
    ClaimStageRefusalDetailKind, ClaimStageRefusalDetailKindAdmissionReturn,
    ClaimStageSettledOrInFlightRefusalDetail, ClaimStageSettledRecoveryAction,
    ClaimStageSettledRecoveryActionAdmissionReturn, ClaimStageSlot, MAX_RECOVERED_PIECE_GROUP_KEYS,
};
pub use super::interface_inputs::{
    BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysConstructorParams,
    BoundedRecoveredPieceGroupKeysOverflowError, BoundedRecoveredPieceGroupKeysReturn,
    ClaimEscrowUnconsumedInputs, ClaimStageUnconsumedInputForm, ClaimStageUnconsumedInputs,
    PublishSuccessorUnconsumedInputs, ReplaceCredentialUnconsumedInputs,
    SingleRecoveredPieceGroupKeyParams,
};
