//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for the fourteen infallible [`super::TransportError`] constructor parameter structs.

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_observed_settlement_outcome, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::MerkleCodecKind;
use protocol_products::piece_geometry::PieceIndex;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportCapabilityField, TransportDeclarationError, TransportIdentifier, TransportInputSlot,
    TransportObjectKind, TransportOperationKind, TransportSlotRelation,
};

use super::interface::{
    OpaqueTransportMemberError, TransportDisposition, TransportInterruptionReason,
    TransportObjectErrorScope, TransportPieceVerificationFailureReason, TransportReceiptBoundary,
    TransportResumableWindowProgress,
};
use super::interface_narrowings_and_params::{
    DistinctInputEnvelopeForms, DistinctInputFingerprints, DistinctOutputEnvelopeForms,
    TransportAlreadyClaimedDisposition, TransportAlreadyClaimedOutputErrorParams,
    TransportDeclarationValidationRefusalParams, TransportHolderScopeRefusalParams,
    TransportInputEnvelopeFormRefusalParams, TransportInputSlotCapabilityRefusalParams,
    TransportKeyPayloadMismatchErrorParams, TransportLiveLeaseConflictErrorParams,
    TransportLiveLeaseDisposition, TransportMemberSourceErrorParams, TransportNetworkOperationKind,
    TransportOutputEnvelopeFormRefusalParams, TransportPieceMerkleVerificationRefusalParams,
    TransportReplayedFailureDisposition, TransportReplayedFailureErrorParams,
    TransportResumableTransferInterruptedParams, TransportSlotRelationRefusalParams,
    TransportUnselectedIdentifierDisposition, TransportUnselectedIdentifierErrorParams,
};
use super::mock::{
    CompareInputEnvelopeFormsParamsOverrides, CompareInputFingerprintsParamsOverrides,
    CompareOutputEnvelopeFormsParamsOverrides, SyntheticTransportMemberErrorOverrides,
    TransportResumableWindowProgressConstructorParamsOverrides,
    build_distinct_input_envelope_forms, build_distinct_input_fingerprints,
    build_distinct_output_envelope_forms, build_synthetic_transport_member_error,
    build_transport_object_error_scope, build_transport_resumable_window_progress,
};

/// Optional field overrides for [`build_transport_member_source_error_params`].
#[derive(Debug, Default)]
pub struct TransportMemberSourceErrorParamsOverrides {
    /// Optional replacement [`TransportDisposition`].
    pub disposition: Option<TransportDisposition>,
    /// Optional replacement [`TransportIdentifier`].
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`OpaqueTransportMemberError`].
    pub source: Option<OpaqueTransportMemberError>,
}

/// Builds valid [`TransportMemberSourceErrorParams`] carrying a boxed [`super::SyntheticTransportMemberError`].
#[must_use]
pub fn build_transport_member_source_error_params(
    overrides: TransportMemberSourceErrorParamsOverrides,
) -> TransportMemberSourceErrorParams {
    TransportMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(TransportDisposition::PreEffectFailure),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(TransportIdentifier::Rqbit),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(TransportOperationKind::AcquireVerifiedPieces)),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_synthetic_transport_member_error(
                SyntheticTransportMemberErrorOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_transport_unselected_identifier_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportUnselectedIdentifierErrorParamsOverrides {
    /// Optional replacement [`TransportUnselectedIdentifierDisposition`].
    pub disposition: Option<TransportUnselectedIdentifierDisposition>,
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
}

/// Builds valid [`TransportUnselectedIdentifierErrorParams`] with documented defaults.
#[must_use]
pub fn build_transport_unselected_identifier_error_params(
    overrides: TransportUnselectedIdentifierErrorParamsOverrides,
) -> TransportUnselectedIdentifierErrorParams {
    TransportUnselectedIdentifierErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(TransportUnselectedIdentifierDisposition::ValueRefusal),
        identifier: overrides.identifier.unwrap_or(TransportIdentifier::Rqbit),
        operation_kind: overrides.operation_kind.unwrap_or(None),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_transport_input_envelope_form_refusal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportInputEnvelopeFormRefusalParamsOverrides {
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`DistinctInputEnvelopeForms`].
    pub forms: Option<DistinctInputEnvelopeForms>,
}

/// Builds valid [`TransportInputEnvelopeFormRefusalParams`] with documented defaults.
#[must_use]
pub fn build_transport_input_envelope_form_refusal_params(
    overrides: TransportInputEnvelopeFormRefusalParamsOverrides,
) -> TransportInputEnvelopeFormRefusalParams {
    TransportInputEnvelopeFormRefusalParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(TransportIdentifier::Rqbit)),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
        forms: overrides.forms.unwrap_or_else(|| {
            build_distinct_input_envelope_forms(CompareInputEnvelopeFormsParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_transport_output_envelope_form_refusal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportOutputEnvelopeFormRefusalParamsOverrides {
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`DistinctOutputEnvelopeForms`].
    pub forms: Option<DistinctOutputEnvelopeForms>,
}

/// Builds valid [`TransportOutputEnvelopeFormRefusalParams`] with documented defaults.
#[must_use]
pub fn build_transport_output_envelope_form_refusal_params(
    overrides: TransportOutputEnvelopeFormRefusalParamsOverrides,
) -> TransportOutputEnvelopeFormRefusalParams {
    TransportOutputEnvelopeFormRefusalParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(TransportIdentifier::Rqbit)),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
        forms: overrides.forms.unwrap_or_else(|| {
            build_distinct_output_envelope_forms(
                CompareOutputEnvelopeFormsParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_transport_input_slot_capability_refusal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportInputSlotCapabilityRefusalParamsOverrides {
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`TransportInputSlot`].
    pub slot: Option<TransportInputSlot>,
    /// Optional replacement [`TransportCapabilityField`].
    pub capability_field: Option<TransportCapabilityField>,
}

/// Builds valid [`TransportInputSlotCapabilityRefusalParams`] with documented defaults.
#[must_use]
pub fn build_transport_input_slot_capability_refusal_params(
    overrides: TransportInputSlotCapabilityRefusalParamsOverrides,
) -> TransportInputSlotCapabilityRefusalParams {
    TransportInputSlotCapabilityRefusalParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(TransportIdentifier::Rqbit)),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(TransportOperationKind::AcquireVerifiedPieces)),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
        slot: overrides.slot.unwrap_or(TransportInputSlot::ObjectTarget),
        capability_field: overrides
            .capability_field
            .unwrap_or(TransportCapabilityField::AcceptedObjectKinds),
    }
}

/// Optional field overrides for [`build_transport_slot_relation_refusal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportSlotRelationRefusalParamsOverrides {
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`TransportSlotRelation`].
    pub violated_relation: Option<TransportSlotRelation>,
}

/// Builds valid [`TransportSlotRelationRefusalParams`] with documented defaults.
#[must_use]
pub fn build_transport_slot_relation_refusal_params(
    overrides: TransportSlotRelationRefusalParamsOverrides,
) -> TransportSlotRelationRefusalParams {
    TransportSlotRelationRefusalParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(TransportIdentifier::Rqbit)),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(TransportOperationKind::StageVerifiedObjectForSeeding)),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
        violated_relation: overrides
            .violated_relation
            .unwrap_or(TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot),
    }
}

/// Optional field overrides for [`build_transport_holder_scope_refusal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportHolderScopeRefusalParamsOverrides {
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`TransportCapabilityField`].
    pub violated_field: Option<TransportCapabilityField>,
    /// Optional replacement [`TransportOperationKind`].
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional replacement [`TransportObjectKind`].
    pub object_kind: Option<TransportObjectKind>,
    /// Optional replacement [`SwarmLocatorKind`].
    pub locator_kind: Option<SwarmLocatorKind>,
    /// Optional replacement `Option<CandidatePeerPolicy>`.
    pub peer_dial_policy: Option<Option<CandidatePeerPolicy>>,
}

/// Builds valid [`TransportHolderScopeRefusalParams`] with documented defaults.
#[must_use]
pub fn build_transport_holder_scope_refusal_params(
    overrides: TransportHolderScopeRefusalParamsOverrides,
) -> TransportHolderScopeRefusalParams {
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(TransportOperationKind::AcquireVerifiedPieces);
    let default_policy = if operation_kind.uses_network_peers() {
        Some(CandidatePeerPolicy::GlobalUnicastAdmitted)
    } else {
        None
    };
    TransportHolderScopeRefusalParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(TransportIdentifier::Rqbit)),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
        violated_field: overrides
            .violated_field
            .unwrap_or(TransportCapabilityField::AllowedOperations),
        operation_kind,
        object_kind: overrides
            .object_kind
            .unwrap_or(TransportObjectKind::DeploymentCiphertext),
        locator_kind: overrides
            .locator_kind
            .unwrap_or(SwarmLocatorKind::BitTorrentV1),
        peer_dial_policy: overrides.peer_dial_policy.unwrap_or(default_policy),
    }
}

/// Optional field overrides for [`build_transport_declaration_validation_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportDeclarationValidationRefusalParamsOverrides {
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`TransportReceiptBoundary`].
    pub boundary: Option<TransportReceiptBoundary>,
    /// Optional replacement [`TransportDeclarationError`].
    pub error: Option<TransportDeclarationError>,
}

/// Builds valid [`TransportDeclarationValidationRefusalParams`] with documented defaults.
#[must_use]
pub fn build_transport_declaration_validation_refusal_params(
    overrides: TransportDeclarationValidationRefusalParamsOverrides,
) -> TransportDeclarationValidationRefusalParams {
    TransportDeclarationValidationRefusalParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(TransportIdentifier::Rqbit)),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(TransportOperationKind::AcquireVerifiedPieces)),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
        boundary: overrides
            .boundary
            .unwrap_or(TransportReceiptBoundary::InputEnvelope),
        error: overrides
            .error
            .unwrap_or(TransportDeclarationError::EmptyLocatorSet),
    }
}

/// Optional field overrides for [`build_transport_piece_merkle_verification_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransportPieceMerkleVerificationRefusalParamsOverrides {
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`TransportObjectErrorScope`].
    pub object_scope: Option<TransportObjectErrorScope>,
    /// Optional replacement [`MerkleCodecKind`].
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    /// Optional replacement [`SwarmCodecKind`].
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    /// Optional replacement `Option<PieceIndex>`.
    pub offending_piece_index: Option<Option<PieceIndex>>,
    /// Optional replacement [`TransportPieceVerificationFailureReason`].
    pub reason: Option<TransportPieceVerificationFailureReason>,
}

/// Builds valid [`TransportPieceMerkleVerificationRefusalParams`] with documented defaults.
#[must_use]
pub fn build_transport_piece_merkle_verification_refusal_params(
    overrides: TransportPieceMerkleVerificationRefusalParamsOverrides,
) -> TransportPieceMerkleVerificationRefusalParams {
    TransportPieceMerkleVerificationRefusalParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(TransportIdentifier::Rqbit)),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(TransportOperationKind::AcquireVerifiedPieces)),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
        object_scope: overrides
            .object_scope
            .unwrap_or_else(build_transport_object_error_scope),
        merkle_codec_kind: overrides
            .merkle_codec_kind
            .unwrap_or(MerkleCodecKind::FieldFrame),
        swarm_codec_kind: overrides
            .swarm_codec_kind
            .unwrap_or(SwarmCodecKind::FieldFrame),
        offending_piece_index: overrides.offending_piece_index.unwrap_or(None),
        reason: overrides
            .reason
            .unwrap_or(TransportPieceVerificationFailureReason::StreamingMerklePathMismatch),
    }
}

/// Optional field overrides for [`build_transport_resumable_transfer_interrupted_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransportResumableTransferInterruptedParamsOverrides {
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`TransportNetworkOperationKind`].
    pub network_operation_kind: Option<TransportNetworkOperationKind>,
    /// Optional replacement [`TransportObjectErrorScope`].
    pub object_scope: Option<TransportObjectErrorScope>,
    /// Optional replacement [`SwarmLocatorKind`].
    pub locator_kind: Option<SwarmLocatorKind>,
    /// Optional replacement [`TransportInterruptionReason`].
    pub reason: Option<TransportInterruptionReason>,
    /// Optional replacement [`TransportResumableWindowProgress`].
    pub progress: Option<TransportResumableWindowProgress>,
}

/// Builds valid [`TransportResumableTransferInterruptedParams`] with documented defaults.
#[must_use]
pub fn build_transport_resumable_transfer_interrupted_params(
    overrides: TransportResumableTransferInterruptedParamsOverrides,
) -> TransportResumableTransferInterruptedParams {
    TransportResumableTransferInterruptedParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(TransportIdentifier::Rqbit)),
        idempotency_key: overrides.idempotency_key.unwrap_or(None),
        network_operation_kind: overrides
            .network_operation_kind
            .unwrap_or(TransportNetworkOperationKind::AcquireVerifiedPieces),
        object_scope: overrides
            .object_scope
            .unwrap_or_else(build_transport_object_error_scope),
        locator_kind: overrides
            .locator_kind
            .unwrap_or(SwarmLocatorKind::BitTorrentV1),
        reason: overrides
            .reason
            .unwrap_or(TransportInterruptionReason::PeerDisconnected),
        progress: overrides.progress.unwrap_or_else(|| {
            build_transport_resumable_window_progress(
                TransportResumableWindowProgressConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_transport_live_lease_conflict_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportLiveLeaseConflictErrorParamsOverrides {
    /// Optional replacement [`TransportLiveLeaseDisposition`].
    pub disposition: Option<TransportLiveLeaseDisposition>,
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
}

/// Builds valid [`TransportLiveLeaseConflictErrorParams`] with documented defaults.
#[must_use]
pub fn build_transport_live_lease_conflict_error_params(
    overrides: TransportLiveLeaseConflictErrorParamsOverrides,
) -> TransportLiveLeaseConflictErrorParams {
    TransportLiveLeaseConflictErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(TransportLiveLeaseDisposition::PreEffectFailure),
        member_identifier: overrides.member_identifier.unwrap_or(None),
        operation_kind: overrides.operation_kind.unwrap_or(None),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        active_fencing_token: overrides.active_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_transport_key_payload_mismatch_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportKeyPayloadMismatchErrorParamsOverrides {
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`DistinctInputFingerprints`].
    pub fingerprints: Option<DistinctInputFingerprints>,
}

/// Builds valid [`TransportKeyPayloadMismatchErrorParams`] with documented defaults.
#[must_use]
pub fn build_transport_key_payload_mismatch_error_params(
    overrides: TransportKeyPayloadMismatchErrorParamsOverrides,
) -> TransportKeyPayloadMismatchErrorParams {
    TransportKeyPayloadMismatchErrorParams {
        member_identifier: overrides.member_identifier.unwrap_or(None),
        operation_kind: overrides.operation_kind.unwrap_or(None),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        fingerprints: overrides.fingerprints.unwrap_or_else(|| {
            build_distinct_input_fingerprints(CompareInputFingerprintsParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_transport_already_claimed_output_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportAlreadyClaimedOutputErrorParamsOverrides {
    /// Optional replacement [`TransportAlreadyClaimedDisposition`].
    pub disposition: Option<TransportAlreadyClaimedDisposition>,
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds valid [`TransportAlreadyClaimedOutputErrorParams`] with documented defaults.
#[must_use]
pub fn build_transport_already_claimed_output_error_params(
    overrides: TransportAlreadyClaimedOutputErrorParamsOverrides,
) -> TransportAlreadyClaimedOutputErrorParams {
    TransportAlreadyClaimedOutputErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(TransportAlreadyClaimedDisposition::ValueRefusal),
        member_identifier: overrides.member_identifier.unwrap_or(None),
        operation_kind: overrides.operation_kind.unwrap_or(None),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_transport_replayed_failure_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportReplayedFailureErrorParamsOverrides {
    /// Optional replacement [`TransportReplayedFailureDisposition`].
    pub disposition: Option<TransportReplayedFailureDisposition>,
    /// Optional replacement `Option<TransportIdentifier>`.
    pub member_identifier: Option<Option<TransportIdentifier>>,
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`ObservedSettlementOutcome`].
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds valid [`TransportReplayedFailureErrorParams`] with documented defaults.
#[must_use]
pub fn build_transport_replayed_failure_error_params(
    overrides: TransportReplayedFailureErrorParamsOverrides,
) -> TransportReplayedFailureErrorParams {
    TransportReplayedFailureErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(TransportReplayedFailureDisposition::SettledPostEffectFailure),
        member_identifier: overrides.member_identifier.unwrap_or(None),
        operation_kind: overrides.operation_kind.unwrap_or(None),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}
