//! Pure pre-decode composition-acceptance payload construction and refusal mapping for [`super::TransportPortSubstitute`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::MerkleVerifiedSliceForm;
use protocol_products::swarm_locators::{
    CandidatePeerProduct, SwarmLocatorForm, SwarmLocatorProduct,
};

use crate::acceptance::{
    AcceptTransportCompositionPayload, TransportCompositionRefusal, TransportObjectTargetSlotForms,
    TransportPieceCoverageMode, TransportVerifiedPiecesSlotForms,
};
use crate::declaration::{
    SwarmObjectIdentity, SwarmObjectTarget, TransportCapabilityField, TransportIdentifier,
    TransportInputSlot, TransportOperationKind, TransportStagePlanParams,
    TransportTransferEnvelope, VerifiedPieceBatchPayload,
};
use crate::error::{
    CompareInputEnvelopeFormsParams, DistinctInputEnvelopeForms, InputEnvelopeFormComparison,
    TransportError, TransportHolderScopeRefusalParams, TransportInputEnvelopeFormRefusalParams,
    TransportInputSlotCapabilityRefusalParams, TransportSlotRelationRefusalParams,
};

fn collect_slice_forms_deferring_empty_bounds(
    target: &SwarmObjectTarget,
    payload: &VerifiedPieceBatchPayload,
) -> BTreeSet<MerkleVerifiedSliceForm> {
    let mut forms = match payload {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf { root_leaf_slice } => {
            BTreeSet::from([root_leaf_slice.form()])
        }
        VerifiedPieceBatchPayload::Pieces { pieces } => {
            let mut acc = BTreeSet::new();
            for piece in pieces {
                for slice in piece.verified_slices() {
                    acc.insert(slice.form());
                }
            }
            acc
        }
    };
    if forms.is_empty() {
        forms.insert(target.form().merkle_verified_slice_form());
    }
    forms
}

pub(super) fn build_pre_decode_acceptance_payload(
    envelope: &TransportTransferEnvelope,
) -> AcceptTransportCompositionPayload {
    let target = envelope.target();
    let (deployment_id_form, parameter_set_digest_form) = match target.identity() {
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            (Some(deployment_id.form_descriptor()), None)
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => (
            Some(deployment_id.form_descriptor()),
            Some(parameter_set_digest.form_descriptor()),
        ),
        SwarmObjectIdentity::RootScopedCiphertext => (None, None),
    };
    let object_target = TransportObjectTargetSlotForms {
        target_form: target.form(),
        deployment_id_form,
        parameter_set_digest_form,
        object_root_form: target.object_root_product().form(),
        piece_geometry_form: target.piece_geometry_product().form(),
    };

    match envelope {
        TransportTransferEnvelope::TranslateRootToLocator(req) => {
            let coverage_mode = match req.verified_payload() {
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => {
                    if target.piece_count() == 0 {
                        TransportPieceCoverageMode::CompleteObjectExtent
                    } else {
                        TransportPieceCoverageMode::IncrementalPieceWindow
                    }
                }
                VerifiedPieceBatchPayload::Pieces { pieces } => {
                    if pieces.is_empty()
                        || u64::try_from(pieces.len()).ok() == Some(target.piece_count())
                    {
                        TransportPieceCoverageMode::CompleteObjectExtent
                    } else {
                        TransportPieceCoverageMode::IncrementalPieceWindow
                    }
                }
            };
            AcceptTransportCompositionPayload {
                envelope_form: envelope.form(),
                object_target,
                outboard_form: Some(req.outboard().form()),
                verified_pieces: Some(TransportVerifiedPiecesSlotForms {
                    verified_slice_forms: collect_slice_forms_deferring_empty_bounds(
                        target,
                        req.verified_payload(),
                    ),
                    coverage_mode,
                }),
                swarm_locator_forms: None,
                candidate_peer_forms: None,
                dag_provenance: None,
            }
        }
        TransportTransferEnvelope::AcquireVerifiedPieces(req) => {
            let mut locator_forms: BTreeSet<SwarmLocatorForm> = req
                .locators()
                .iter()
                .map(SwarmLocatorProduct::form)
                .collect();
            if locator_forms.is_empty() {
                locator_forms.insert(envelope.form().locator_form());
            }
            let candidate_peer_forms = if req.candidate_peers().is_empty() {
                None
            } else {
                Some(
                    req.candidate_peers()
                        .iter()
                        .map(CandidatePeerProduct::form)
                        .collect(),
                )
            };
            AcceptTransportCompositionPayload {
                envelope_form: envelope.form(),
                object_target,
                outboard_form: None,
                verified_pieces: None,
                swarm_locator_forms: Some(locator_forms),
                candidate_peer_forms,
                dag_provenance: None,
            }
        }
        TransportTransferEnvelope::StageVerifiedObjectForSeeding(req) => {
            let coverage_mode = match req.verified_payload() {
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => {
                    if target.piece_count() == 0 {
                        TransportPieceCoverageMode::CompleteObjectExtent
                    } else {
                        TransportPieceCoverageMode::IncrementalPieceWindow
                    }
                }
                VerifiedPieceBatchPayload::Pieces { pieces } => {
                    if pieces.is_empty()
                        || u64::try_from(pieces.len()).ok() == Some(target.piece_count())
                    {
                        TransportPieceCoverageMode::CompleteObjectExtent
                    } else {
                        TransportPieceCoverageMode::IncrementalPieceWindow
                    }
                }
            };
            let mut locator_forms: BTreeSet<SwarmLocatorForm> = req
                .locators()
                .iter()
                .map(SwarmLocatorProduct::form)
                .collect();
            if locator_forms.is_empty() {
                locator_forms.insert(envelope.form().locator_form());
            }
            let candidate_peer_forms = if req.candidate_peers().is_empty() {
                None
            } else {
                Some(
                    req.candidate_peers()
                        .iter()
                        .map(CandidatePeerProduct::form)
                        .collect(),
                )
            };
            AcceptTransportCompositionPayload {
                envelope_form: envelope.form(),
                object_target,
                outboard_form: Some(req.outboard().form()),
                verified_pieces: Some(TransportVerifiedPiecesSlotForms {
                    verified_slice_forms: collect_slice_forms_deferring_empty_bounds(
                        target,
                        req.verified_payload(),
                    ),
                    coverage_mode,
                }),
                swarm_locator_forms: Some(locator_forms),
                candidate_peer_forms,
                dag_provenance: None,
            }
        }
    }
}

pub(super) fn map_composition_refusal_to_transport_error(
    member: TransportIdentifier,
    plan_params: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    refusal: TransportCompositionRefusal,
) -> TransportError {
    let op = plan_params.operation_kind();
    let locator_slot = match op {
        TransportOperationKind::TranslateRootToLocator => TransportInputSlot::ObjectTarget,
        TransportOperationKind::AcquireVerifiedPieces
        | TransportOperationKind::StageVerifiedObjectForSeeding => {
            TransportInputSlot::SwarmLocators
        }
    };
    match refusal {
        TransportCompositionRefusal::EnvelopeFormMismatch {
            expected_form,
            actual_form,
            ..
        } => match DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams {
            expected_form,
            actual_form,
        }) {
            InputEnvelopeFormComparison::Distinct(forms) => {
                TransportError::input_envelope_form_refusal(
                    TransportInputEnvelopeFormRefusalParams {
                        member_identifier: Some(member),
                        idempotency_key: Some(idempotency_key),
                        forms,
                    },
                )
            }
            InputEnvelopeFormComparison::Identical { .. } => {
                TransportError::input_slot_capability_refusal(
                    TransportInputSlotCapabilityRefusalParams {
                        member_identifier: Some(member),
                        operation_kind: Some(op),
                        idempotency_key: Some(idempotency_key),
                        slot: TransportInputSlot::ObjectTarget,
                        capability_field: TransportCapabilityField::SupportedOperations,
                    },
                )
            }
        },
        TransportCompositionRefusal::OutboardFormMismatch { relation, .. }
        | TransportCompositionRefusal::VerifiedSliceFormMismatch { relation, .. }
        | TransportCompositionRefusal::IncompletePieceCoverageForTranslation { relation, .. }
        | TransportCompositionRefusal::SwarmLocatorFormMismatch { relation, .. }
        | TransportCompositionRefusal::CandidatePeerFormMismatch { relation, .. }
        | TransportCompositionRefusal::SlotProvenanceRelationViolation { relation, .. } => {
            TransportError::slot_relation_refusal(TransportSlotRelationRefusalParams {
                member_identifier: Some(member),
                operation_kind: Some(op),
                idempotency_key: Some(idempotency_key),
                violated_relation: relation,
            })
        }
        TransportCompositionRefusal::HolderScopeDisallowsOperation {
            capability_field, ..
        }
        | TransportCompositionRefusal::HolderScopeDisallowsObjectKind {
            capability_field, ..
        }
        | TransportCompositionRefusal::HolderScopeDisallowsLocatorKind {
            capability_field, ..
        }
        | TransportCompositionRefusal::HolderScopeDisallowsPeerDialPolicy {
            capability_field,
            ..
        } => TransportError::holder_scope_refusal(TransportHolderScopeRefusalParams {
            member_identifier: Some(member),
            idempotency_key: Some(idempotency_key),
            violated_field: capability_field,
            operation_kind: op,
            object_kind: plan_params.target_form().object_kind,
            locator_kind: plan_params.locator_kind(),
            peer_dial_policy: plan_params.peer_dial_policy(),
        }),
        TransportCompositionRefusal::ObjectKindNotAcceptedByMember {
            capability_field, ..
        }
        | TransportCompositionRefusal::CommitmentSchemeNotAcceptedByMember {
            capability_field,
            ..
        }
        | TransportCompositionRefusal::MerkleCodecNotAcceptedByMember {
            capability_field, ..
        }
        | TransportCompositionRefusal::PieceGeometryFormNotAcceptedByMember {
            capability_field,
            ..
        } => TransportError::input_slot_capability_refusal(
            TransportInputSlotCapabilityRefusalParams {
                member_identifier: Some(member),
                operation_kind: Some(op),
                idempotency_key: Some(idempotency_key),
                slot: TransportInputSlot::ObjectTarget,
                capability_field,
            },
        ),
        TransportCompositionRefusal::LocatorKindNotAcceptedByMember {
            capability_field, ..
        }
        | TransportCompositionRefusal::SwarmCodecNotAcceptedByMember {
            capability_field, ..
        } => TransportError::input_slot_capability_refusal(
            TransportInputSlotCapabilityRefusalParams {
                member_identifier: Some(member),
                operation_kind: Some(op),
                idempotency_key: Some(idempotency_key),
                slot: locator_slot,
                capability_field,
            },
        ),
        TransportCompositionRefusal::PeerDialPolicyNotAcceptedByMember {
            capability_field, ..
        } => TransportError::input_slot_capability_refusal(
            TransportInputSlotCapabilityRefusalParams {
                member_identifier: Some(member),
                operation_kind: Some(op),
                idempotency_key: Some(idempotency_key),
                slot: TransportInputSlot::CandidatePeers,
                capability_field,
            },
        ),
        TransportCompositionRefusal::UnsupportedExecutionScope { .. } => {
            TransportError::input_slot_capability_refusal(
                TransportInputSlotCapabilityRefusalParams {
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key: Some(idempotency_key),
                    slot: TransportInputSlot::ObjectTarget,
                    capability_field: TransportCapabilityField::SupportedOperations,
                },
            )
        }
        TransportCompositionRefusal::ObjectTargetFormMismatch { .. }
        | TransportCompositionRefusal::TargetDeploymentIdFormMismatch { .. }
        | TransportCompositionRefusal::TargetParameterSetDigestFormMismatch { .. }
        | TransportCompositionRefusal::TargetIdentityProvenanceShapeMismatch { .. }
        | TransportCompositionRefusal::ZeroProvenanceLineageId
        | TransportCompositionRefusal::UnknownIdentifierName { .. }
        | TransportCompositionRefusal::UnknownWireCode { .. } => {
            TransportError::input_slot_capability_refusal(
                TransportInputSlotCapabilityRefusalParams {
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key: Some(idempotency_key),
                    slot: TransportInputSlot::ObjectTarget,
                    capability_field: TransportCapabilityField::AcceptedObjectKinds,
                },
            )
        }
        TransportCompositionRefusal::TargetMerkleRootFormMismatch { .. } => {
            TransportError::input_slot_capability_refusal(
                TransportInputSlotCapabilityRefusalParams {
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key: Some(idempotency_key),
                    slot: TransportInputSlot::ObjectTarget,
                    capability_field: TransportCapabilityField::AcceptedCommitmentSchemes,
                },
            )
        }
        TransportCompositionRefusal::TargetPieceGeometryFormMismatch { .. } => {
            TransportError::input_slot_capability_refusal(
                TransportInputSlotCapabilityRefusalParams {
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key: Some(idempotency_key),
                    slot: TransportInputSlot::ObjectTarget,
                    capability_field: TransportCapabilityField::AcceptedGeometryForms,
                },
            )
        }
        TransportCompositionRefusal::MissingRequiredInputSlot { slot, .. }
        | TransportCompositionRefusal::UnexpectedInputSlotForOperation { slot, .. }
        | TransportCompositionRefusal::EmptySlotFormDescriptorSet { slot, .. }
        | TransportCompositionRefusal::MissingSlotProvenance { slot, .. }
        | TransportCompositionRefusal::UnexpectedSlotProvenance { slot, .. } => {
            TransportError::input_slot_capability_refusal(
                TransportInputSlotCapabilityRefusalParams {
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key: Some(idempotency_key),
                    slot,
                    capability_field: TransportCapabilityField::SupportedOperations,
                },
            )
        }
        TransportCompositionRefusal::UnfilteredCandidatePeerFormForbidden { .. } => {
            TransportError::input_slot_capability_refusal(
                TransportInputSlotCapabilityRefusalParams {
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key: Some(idempotency_key),
                    slot: TransportInputSlot::CandidatePeers,
                    capability_field: TransportCapabilityField::AcceptedPeerDialPolicies,
                },
            )
        }
    }
}
