//! Input-slot presence, form-descriptor, piece-coverage, and pre-fold DAG slot-lineage provenance checks for [`super::accept_transport_composition`].

use protocol_products::merkle_commitment::MerkleOutboardForm;
use protocol_products::swarm_locators::CandidatePeerPolicy;

use crate::declaration::{
    TransportIdentifier, TransportInputSlot, TransportObjectKind, TransportObjectTargetForm,
    TransportOperationKind, TransportSlotRelation, TransportStagePlanParams,
    TransportTransferEnvelopeForm,
};

use super::interface::{
    AcceptTransportCompositionPayload, InternalAcceptanceCheckReturn, TransportCompositionRefusal,
    TransportDagSlotProvenance, TransportPieceCoverageMode, TransportVerifiedPiecesSlotForms,
};

fn check_outboard_and_verified_pieces(
    member: TransportIdentifier,
    operation_kind: TransportOperationKind,
    target_form: TransportObjectTargetForm,
    actual_outboard_form: MerkleOutboardForm,
    verified_pieces: &TransportVerifiedPiecesSlotForms,
) -> InternalAcceptanceCheckReturn {
    if verified_pieces.verified_slice_forms.is_empty() {
        return Err(TransportCompositionRefusal::EmptySlotFormDescriptorSet {
            member,
            slot: TransportInputSlot::VerifiedPieces,
        });
    }
    let expected_outboard_form = target_form.merkle_outboard_form();
    if actual_outboard_form != expected_outboard_form {
        return Err(TransportCompositionRefusal::OutboardFormMismatch {
            member,
            relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
            expected_form: expected_outboard_form,
            actual_form: actual_outboard_form,
        });
    }
    let expected_slice_form = target_form.merkle_verified_slice_form();
    for &actual_form in &verified_pieces.verified_slice_forms {
        if actual_form != expected_slice_form {
            return Err(TransportCompositionRefusal::VerifiedSliceFormMismatch {
                member,
                relation:
                    TransportSlotRelation::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent,
                expected_form: expected_slice_form,
                actual_form,
            });
        }
    }
    match (operation_kind, verified_pieces.coverage_mode) {
        (
            TransportOperationKind::TranslateRootToLocator,
            TransportPieceCoverageMode::IncrementalPieceWindow,
        ) => Err(
            TransportCompositionRefusal::IncompletePieceCoverageForTranslation {
                member,
                relation: TransportSlotRelation::VerifiedPiecesCoverRequestedGeometrySpans,
                actual_coverage: TransportPieceCoverageMode::IncrementalPieceWindow,
            },
        ),
        (
            TransportOperationKind::TranslateRootToLocator,
            TransportPieceCoverageMode::CompleteObjectExtent,
        )
        | (
            TransportOperationKind::AcquireVerifiedPieces
            | TransportOperationKind::StageVerifiedObjectForSeeding,
            TransportPieceCoverageMode::CompleteObjectExtent
            | TransportPieceCoverageMode::IncrementalPieceWindow,
        ) => Ok(()),
    }
}

fn check_locators_and_candidate_peers(
    member: TransportIdentifier,
    operation_kind: TransportOperationKind,
    expected_input_form: TransportTransferEnvelopeForm,
    payload: &AcceptTransportCompositionPayload,
) -> InternalAcceptanceCheckReturn {
    let Some(ref locator_forms) = payload.swarm_locator_forms else {
        return Err(TransportCompositionRefusal::MissingRequiredInputSlot {
            member,
            operation_kind,
            slot: TransportInputSlot::SwarmLocators,
        });
    };
    if locator_forms.is_empty() {
        return Err(TransportCompositionRefusal::EmptySlotFormDescriptorSet {
            member,
            slot: TransportInputSlot::SwarmLocators,
        });
    }
    if let Some(ref peer_forms) = payload.candidate_peer_forms
        && peer_forms.is_empty()
    {
        return Err(TransportCompositionRefusal::EmptySlotFormDescriptorSet {
            member,
            slot: TransportInputSlot::CandidatePeers,
        });
    }
    let expected_locator_form = expected_input_form.locator_form();
    let expected_scope = expected_input_form
        .target_form()
        .object_kind
        .locator_scope();
    for &actual_form in locator_forms {
        if actual_form != expected_locator_form {
            return Err(TransportCompositionRefusal::SwarmLocatorFormMismatch {
                member,
                relation: TransportSlotRelation::TargetAndLocatorsShareScopeIdentitiesAndRoot,
                expected_scope,
                expected_form: expected_locator_form,
                actual_form,
            });
        }
    }
    if let Some(ref peer_forms) = payload.candidate_peer_forms {
        let Some(expected_peer_form) = expected_input_form.candidate_peer_form() else {
            return Err(
                TransportCompositionRefusal::UnexpectedInputSlotForOperation {
                    member,
                    operation_kind,
                    slot: TransportInputSlot::CandidatePeers,
                },
            );
        };
        for &actual_form in peer_forms {
            if actual_form.policy() == CandidatePeerPolicy::ObservedUnfiltered {
                return Err(
                    TransportCompositionRefusal::UnfilteredCandidatePeerFormForbidden {
                        member,
                        actual_form,
                    },
                );
            }
            if actual_form != expected_peer_form {
                return Err(TransportCompositionRefusal::CandidatePeerFormMismatch {
                    member,
                    relation: TransportSlotRelation::TargetAndCandidatePeersShareSchemeAndRoot,
                    expected_form: expected_peer_form,
                    actual_form,
                });
            }
        }
    }
    Ok(())
}

pub(super) fn check_operation_slots(
    member: TransportIdentifier,
    stage_plan_params: TransportStagePlanParams,
    payload: &AcceptTransportCompositionPayload,
) -> InternalAcceptanceCheckReturn {
    let operation_kind = stage_plan_params.operation_kind();
    let target_form = stage_plan_params.target_form();
    let expected_input_form = stage_plan_params.expected_input_form();
    match operation_kind {
        TransportOperationKind::TranslateRootToLocator => {
            let Some(actual_outboard_form) = payload.outboard_form else {
                return Err(TransportCompositionRefusal::MissingRequiredInputSlot {
                    member,
                    operation_kind,
                    slot: TransportInputSlot::Outboard,
                });
            };
            let Some(ref verified_pieces) = payload.verified_pieces else {
                return Err(TransportCompositionRefusal::MissingRequiredInputSlot {
                    member,
                    operation_kind,
                    slot: TransportInputSlot::VerifiedPieces,
                });
            };
            if payload.swarm_locator_forms.is_some() {
                return Err(
                    TransportCompositionRefusal::UnexpectedInputSlotForOperation {
                        member,
                        operation_kind,
                        slot: TransportInputSlot::SwarmLocators,
                    },
                );
            }
            if payload.candidate_peer_forms.is_some() {
                return Err(
                    TransportCompositionRefusal::UnexpectedInputSlotForOperation {
                        member,
                        operation_kind,
                        slot: TransportInputSlot::CandidatePeers,
                    },
                );
            }
            check_outboard_and_verified_pieces(
                member,
                operation_kind,
                target_form,
                actual_outboard_form,
                verified_pieces,
            )
        }
        TransportOperationKind::AcquireVerifiedPieces => {
            if payload.outboard_form.is_some() {
                return Err(
                    TransportCompositionRefusal::UnexpectedInputSlotForOperation {
                        member,
                        operation_kind,
                        slot: TransportInputSlot::Outboard,
                    },
                );
            }
            if payload.verified_pieces.is_some() {
                return Err(
                    TransportCompositionRefusal::UnexpectedInputSlotForOperation {
                        member,
                        operation_kind,
                        slot: TransportInputSlot::VerifiedPieces,
                    },
                );
            }
            check_locators_and_candidate_peers(member, operation_kind, expected_input_form, payload)
        }
        TransportOperationKind::StageVerifiedObjectForSeeding => {
            let Some(actual_outboard_form) = payload.outboard_form else {
                return Err(TransportCompositionRefusal::MissingRequiredInputSlot {
                    member,
                    operation_kind,
                    slot: TransportInputSlot::Outboard,
                });
            };
            let Some(ref verified_pieces) = payload.verified_pieces else {
                return Err(TransportCompositionRefusal::MissingRequiredInputSlot {
                    member,
                    operation_kind,
                    slot: TransportInputSlot::VerifiedPieces,
                });
            };
            if payload.swarm_locator_forms.is_none() {
                return Err(TransportCompositionRefusal::MissingRequiredInputSlot {
                    member,
                    operation_kind,
                    slot: TransportInputSlot::SwarmLocators,
                });
            }
            check_outboard_and_verified_pieces(
                member,
                operation_kind,
                target_form,
                actual_outboard_form,
                verified_pieces,
            )?;
            check_locators_and_candidate_peers(member, operation_kind, expected_input_form, payload)
        }
    }
}

fn check_slot_provenance_presence(
    member: TransportIdentifier,
    operation_kind: TransportOperationKind,
    slot: TransportInputSlot,
    slot_present: bool,
    provenance_present: bool,
) -> InternalAcceptanceCheckReturn {
    match (slot_present, provenance_present) {
        (true, true) | (false, false) => Ok(()),
        (true, false) => Err(TransportCompositionRefusal::MissingSlotProvenance { member, slot }),
        (false, true) => Err(TransportCompositionRefusal::UnexpectedSlotProvenance {
            member,
            operation_kind,
            slot,
        }),
    }
}

pub(super) fn check_dag_provenance(
    member: TransportIdentifier,
    stage_plan_params: TransportStagePlanParams,
    payload: &AcceptTransportCompositionPayload,
    provenance: TransportDagSlotProvenance,
) -> InternalAcceptanceCheckReturn {
    let operation_kind = stage_plan_params.operation_kind();
    let object_kind = stage_plan_params.target_form().object_kind;
    let valid_identity_shape = match object_kind {
        TransportObjectKind::DeploymentCiphertext => {
            provenance.target.deployment_id_lineage.is_some()
                && provenance.target.parameter_set_digest_lineage.is_none()
        }
        TransportObjectKind::HeaderSidecar => {
            provenance.target.deployment_id_lineage.is_some()
                && provenance.target.parameter_set_digest_lineage.is_some()
        }
        TransportObjectKind::RootScopedCiphertext => {
            provenance.target.deployment_id_lineage.is_none()
                && provenance.target.parameter_set_digest_lineage.is_none()
        }
    };
    if !valid_identity_shape {
        return Err(
            TransportCompositionRefusal::TargetIdentityProvenanceShapeMismatch {
                member,
                object_kind,
            },
        );
    }
    check_slot_provenance_presence(
        member,
        operation_kind,
        TransportInputSlot::Outboard,
        payload.outboard_form.is_some(),
        provenance.outboard_root_lineage.is_some(),
    )?;
    check_slot_provenance_presence(
        member,
        operation_kind,
        TransportInputSlot::VerifiedPieces,
        payload.verified_pieces.is_some(),
        provenance.verified_pieces.is_some(),
    )?;
    check_slot_provenance_presence(
        member,
        operation_kind,
        TransportInputSlot::SwarmLocators,
        payload.swarm_locator_forms.is_some(),
        provenance.swarm_locators.is_some(),
    )?;
    check_slot_provenance_presence(
        member,
        operation_kind,
        TransportInputSlot::CandidatePeers,
        payload.candidate_peer_forms.is_some(),
        provenance.candidate_peers_root_lineage.is_some(),
    )?;

    if let Some(outboard_root) = provenance.outboard_root_lineage
        && outboard_root != provenance.target.root_lineage
    {
        return Err(
            TransportCompositionRefusal::SlotProvenanceRelationViolation {
                member,
                relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
                slot: TransportInputSlot::Outboard,
            },
        );
    }
    if let Some(vp_provenance) = provenance.verified_pieces {
        if vp_provenance.root_lineage != provenance.target.root_lineage
            || vp_provenance.extent_lineage != provenance.target.extent_lineage
        {
            return Err(
                TransportCompositionRefusal::SlotProvenanceRelationViolation {
                    member,
                    relation:
                        TransportSlotRelation::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent,
                    slot: TransportInputSlot::VerifiedPieces,
                },
            );
        }
        if vp_provenance.geometry_lineage != provenance.target.geometry_lineage {
            return Err(
                TransportCompositionRefusal::SlotProvenanceRelationViolation {
                    member,
                    relation: TransportSlotRelation::VerifiedPiecesCoverRequestedGeometrySpans,
                    slot: TransportInputSlot::VerifiedPieces,
                },
            );
        }
    }
    if let Some(locator_provenance) = provenance.swarm_locators
        && (locator_provenance.root_lineage != provenance.target.root_lineage
            || locator_provenance.deployment_id_lineage != provenance.target.deployment_id_lineage
            || locator_provenance.parameter_set_digest_lineage
                != provenance.target.parameter_set_digest_lineage)
    {
        return Err(
            TransportCompositionRefusal::SlotProvenanceRelationViolation {
                member,
                relation: TransportSlotRelation::TargetAndLocatorsShareScopeIdentitiesAndRoot,
                slot: TransportInputSlot::SwarmLocators,
            },
        );
    }
    if let Some(peers_root) = provenance.candidate_peers_root_lineage
        && peers_root != provenance.target.root_lineage
    {
        return Err(
            TransportCompositionRefusal::SlotProvenanceRelationViolation {
                member,
                relation: TransportSlotRelation::TargetAndCandidatePeersShareSchemeAndRoot,
                slot: TransportInputSlot::CandidatePeers,
            },
        );
    }
    Ok(())
}
