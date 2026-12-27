//! Private pre-decode gating (holder scope, envelope form, `accept_transport_composition`,
//! input receipt validation) and `PieceVerifierError`-to-`TransportError` lifting for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::MerkleVerifiedSliceForm;
use protocol_products::swarm_locators::{
    CandidatePeerProduct, SwarmLocatorForm, SwarmLocatorProduct,
};
use transport_port::acceptance::{
    AcceptTransportCompositionDeps, AcceptTransportCompositionParams,
    AcceptTransportCompositionPayload, TransportCompositionRefusal, TransportObjectTargetSlotForms,
    TransportPieceCoverageMode, TransportVerifiedPiecesSlotForms, accept_transport_composition,
};
use transport_port::declaration::{
    SwarmObjectIdentity, SwarmObjectTarget, TransportCapabilityField, TransportDeclaration,
    TransportHolderScope, TransportIdentifier, TransportInputSlot, TransportOperationKind,
    TransportStagePlanParams, TransportTransferEnvelope, ValidateTransportTransferEnvelopeParams,
    VerifiedPieceBatchPayload,
};
use transport_port::error::{
    CompareInputEnvelopeFormsParams, DistinctInputEnvelopeForms, InputEnvelopeFormComparison,
    TransportDeclarationValidationRefusalParams, TransportError, TransportHolderScopeRefusalParams,
    TransportInputEnvelopeFormRefusalParams, TransportInputSlotCapabilityRefusalParams,
    TransportObjectErrorScope, TransportReceiptBoundary, TransportSlotRelationRefusalParams,
};

use crate::error::{
    RqbitDeclarationErrorParams, RqbitHashingErrorParams, RqbitTransportError,
    RqbitVerificationDefectKind, RqbitVerificationDefectParams,
};
use crate::piece_verifier::PieceVerifierError;

use super::interface::InternalAdapterReturn;

pub(super) fn project_object_error_scope(target: &SwarmObjectTarget) -> TransportObjectErrorScope {
    let object_root = target.decoded_root();
    match target.identity() {
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            TransportObjectErrorScope::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root,
            }
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => TransportObjectErrorScope::HeaderSidecar {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            object_root,
        },
        SwarmObjectIdentity::RootScopedCiphertext => {
            TransportObjectErrorScope::RootScopedCiphertext { object_root }
        }
    }
}

pub(super) fn lift_piece_verifier_error(
    operation_kind: TransportOperationKind,
    target: &SwarmObjectTarget,
    error: PieceVerifierError,
) -> Box<TransportError> {
    let rqbit_err = match error {
        PieceVerifierError::Declaration(decl_err) => {
            RqbitTransportError::from_declaration_error(RqbitDeclarationErrorParams {
                operation_kind: Some(operation_kind),
                error: decl_err,
            })
        }
        PieceVerifierError::VerificationDefect {
            defect,
            offending_piece_index,
        } => RqbitTransportError::from_verification_defect(RqbitVerificationDefectParams {
            operation_kind: Some(operation_kind),
            defect,
            object_scope: project_object_error_scope(target),
            offending_piece_index,
        }),
        PieceVerifierError::Hashing { operation, source } => {
            RqbitTransportError::from_hashing_error(RqbitHashingErrorParams {
                transport_operation: Some(operation_kind),
                hashing_operation: operation,
                source: *source,
            })
        }
        PieceVerifierError::UnrecognizedName { .. }
        | PieceVerifierError::InvalidWireCode { .. } => {
            RqbitTransportError::from_verification_defect(RqbitVerificationDefectParams {
                operation_kind: Some(operation_kind),
                defect: RqbitVerificationDefectKind::SchemeAlignmentBroken,
                object_scope: project_object_error_scope(target),
                offending_piece_index: None,
            })
        }
    };
    Box::new(rqbit_err.into_transport_error())
}

pub(super) fn check_holder_scope(
    holder_scope: &TransportHolderScope,
    plan_params: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
) -> InternalAdapterReturn<()> {
    let op = plan_params.operation_kind();
    let object_kind = plan_params.target_form().object_kind;
    let locator_kind = plan_params.locator_kind();
    let peer_dial_policy = plan_params.peer_dial_policy();

    let violated_field = if !holder_scope.allowed_operations().contains(&op) {
        Some(TransportCapabilityField::AllowedOperations)
    } else if !holder_scope.allowed_object_kinds().contains(&object_kind) {
        Some(TransportCapabilityField::AllowedObjectKinds)
    } else if !holder_scope.allowed_locator_kinds().contains(&locator_kind) {
        Some(TransportCapabilityField::AllowedLocatorKinds)
    } else if let Some(policy) = peer_dial_policy
        && !holder_scope.allowed_peer_dial_policies().contains(&policy)
    {
        Some(TransportCapabilityField::AllowedPeerDialPolicies)
    } else {
        None
    };

    if let Some(violated_field) = violated_field {
        return Err(Box::new(TransportError::holder_scope_refusal(
            TransportHolderScopeRefusalParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                idempotency_key: Some(idempotency_key),
                violated_field,
                operation_kind: op,
                object_kind,
                locator_kind,
                peer_dial_policy,
            },
        )));
    }
    Ok(())
}

pub(super) fn check_envelope_form(
    plan_params: TransportStagePlanParams,
    envelope: &TransportTransferEnvelope,
    idempotency_key: StageIdempotencyKey,
) -> InternalAdapterReturn<()> {
    match DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams {
        expected_form: plan_params.expected_input_form(),
        actual_form: envelope.form(),
    }) {
        InputEnvelopeFormComparison::Identical { .. } => Ok(()),
        InputEnvelopeFormComparison::Distinct(forms) => Err(Box::new(
            TransportError::input_envelope_form_refusal(TransportInputEnvelopeFormRefusalParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                idempotency_key: Some(idempotency_key),
                forms,
            }),
        )),
    }
}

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

fn coverage_mode_for_payload(
    target: &SwarmObjectTarget,
    payload: &VerifiedPieceBatchPayload,
) -> TransportPieceCoverageMode {
    match payload {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => {
            if target.piece_count() == 0 {
                TransportPieceCoverageMode::CompleteObjectExtent
            } else {
                TransportPieceCoverageMode::IncrementalPieceWindow
            }
        }
        VerifiedPieceBatchPayload::Pieces { pieces } => {
            if pieces.is_empty() || u64::try_from(pieces.len()).ok() == Some(target.piece_count()) {
                TransportPieceCoverageMode::CompleteObjectExtent
            } else {
                TransportPieceCoverageMode::IncrementalPieceWindow
            }
        }
    }
}

fn build_pre_decode_acceptance_payload(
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
            AcceptTransportCompositionPayload {
                envelope_form: envelope.form(),
                object_target,
                outboard_form: Some(req.outboard().form()),
                verified_pieces: Some(TransportVerifiedPiecesSlotForms {
                    verified_slice_forms: collect_slice_forms_deferring_empty_bounds(
                        target,
                        req.verified_payload(),
                    ),
                    coverage_mode: coverage_mode_for_payload(target, req.verified_payload()),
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
            let candidate_peer_forms = (!req.candidate_peers().is_empty()).then(|| {
                req.candidate_peers()
                    .iter()
                    .map(CandidatePeerProduct::form)
                    .collect()
            });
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
            let mut locator_forms: BTreeSet<SwarmLocatorForm> = req
                .locators()
                .iter()
                .map(SwarmLocatorProduct::form)
                .collect();
            if locator_forms.is_empty() {
                locator_forms.insert(envelope.form().locator_form());
            }
            let candidate_peer_forms = (!req.candidate_peers().is_empty()).then(|| {
                req.candidate_peers()
                    .iter()
                    .map(CandidatePeerProduct::form)
                    .collect()
            });
            AcceptTransportCompositionPayload {
                envelope_form: envelope.form(),
                object_target,
                outboard_form: Some(req.outboard().form()),
                verified_pieces: Some(TransportVerifiedPiecesSlotForms {
                    verified_slice_forms: collect_slice_forms_deferring_empty_bounds(
                        target,
                        req.verified_payload(),
                    ),
                    coverage_mode: coverage_mode_for_payload(target, req.verified_payload()),
                }),
                swarm_locator_forms: Some(locator_forms),
                candidate_peer_forms,
                dag_provenance: None,
            }
        }
    }
}

fn map_composition_refusal(
    plan_params: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    refusal: TransportCompositionRefusal,
) -> TransportError {
    let member = TransportIdentifier::Rqbit;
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
        TransportCompositionRefusal::ZeroProvenanceLineageId
        | TransportCompositionRefusal::UnknownIdentifierName { .. }
        | TransportCompositionRefusal::UnknownWireCode { .. }
        | TransportCompositionRefusal::UnsupportedExecutionScope { .. }
        | TransportCompositionRefusal::ObjectTargetFormMismatch { .. }
        | TransportCompositionRefusal::TargetDeploymentIdFormMismatch { .. }
        | TransportCompositionRefusal::TargetParameterSetDigestFormMismatch { .. }
        | TransportCompositionRefusal::TargetMerkleRootFormMismatch { .. }
        | TransportCompositionRefusal::TargetPieceGeometryFormMismatch { .. }
        | TransportCompositionRefusal::TargetIdentityProvenanceShapeMismatch { .. } => {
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
    }
}

pub(super) fn check_acceptance_and_validate_receipt(
    member_declaration: &TransportDeclaration,
    holder_scope: &TransportHolderScope,
    plan_params: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    envelope: &TransportTransferEnvelope,
) -> InternalAdapterReturn<()> {
    accept_transport_composition(
        &AcceptTransportCompositionDeps,
        AcceptTransportCompositionParams {
            declaration: member_declaration.clone(),
            holder_scope: Some(holder_scope.clone()),
            stage_plan_params: plan_params,
            execution_scope: idempotency_key.scope_kind(),
        },
        build_pre_decode_acceptance_payload(envelope),
    )
    .map_err(|refusal| {
        Box::new(map_composition_refusal(
            plan_params,
            idempotency_key,
            refusal,
        ))
    })?;

    envelope
        .validate_receipt(ValidateTransportTransferEnvelopeParams {
            accepted_form: plan_params.expected_input_form(),
        })
        .map_err(|decl_err| {
            Box::new(TransportError::declaration_validation_refusal(
                TransportDeclarationValidationRefusalParams {
                    member_identifier: Some(TransportIdentifier::Rqbit),
                    operation_kind: Some(plan_params.operation_kind()),
                    idempotency_key: Some(idempotency_key),
                    boundary: TransportReceiptBoundary::InputEnvelope,
                    error: decl_err,
                },
            ))
        })?;
    Ok(())
}
