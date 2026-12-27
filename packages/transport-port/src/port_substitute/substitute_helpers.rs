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

const LARGE_ENVELOPE_CACHE_MIN_BYTES: u64 = 1_048_576;
const MAX_CACHED_LARGE_ENVELOPE_BYTES: u64 = 96 * 1024 * 1024;

fn estimated_payload_bytes(
    target: &crate::declaration::SwarmObjectTarget,
    payload: &VerifiedPieceBatchPayload,
) -> u64 {
    match payload {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => 0,
        VerifiedPieceBatchPayload::Pieces { pieces } => {
            let count = u64::try_from(pieces.len()).unwrap_or(u64::MAX);
            u64::from(target.piece_size_bytes()).saturating_mul(count)
        }
    }
}

fn estimated_envelope_payload_bytes(envelope: &TransportTransferEnvelope) -> u64 {
    match envelope {
        TransportTransferEnvelope::TranslateRootToLocator(req) => {
            estimated_payload_bytes(req.target(), req.verified_payload())
        }
        TransportTransferEnvelope::StageVerifiedObjectForSeeding(req) => {
            estimated_payload_bytes(req.target(), req.verified_payload())
        }
        TransportTransferEnvelope::AcquireVerifiedPieces(_) => 0,
    }
}

pub(super) fn is_large_payload_envelope(envelope: &TransportTransferEnvelope) -> bool {
    let bytes = estimated_envelope_payload_bytes(envelope);
    (LARGE_ENVELOPE_CACHE_MIN_BYTES..=MAX_CACHED_LARGE_ENVELOPE_BYTES).contains(&bytes)
}

struct ValidatedLargeEnvelopeEntry {
    accepted_form: crate::declaration::TransportTransferEnvelopeForm,
    envelope: TransportTransferEnvelope,
    btih: Option<[u8; protocol_products::swarm_locators::BTIH_V1_BYTE_LENGTH]>,
}

#[derive(Default)]
pub(super) struct ValidatedLargeEnvelopeCache {
    entries: Vec<ValidatedLargeEnvelopeEntry>,
    total_estimated_bytes: u64,
}

impl ValidatedLargeEnvelopeCache {
    pub(super) fn lookup(
        &self,
        accepted_form: crate::declaration::TransportTransferEnvelopeForm,
        envelope: &TransportTransferEnvelope,
    ) -> Option<Option<[u8; protocol_products::swarm_locators::BTIH_V1_BYTE_LENGTH]>> {
        self.entries
            .iter()
            .find(|entry| entry.accepted_form == accepted_form && &entry.envelope == envelope)
            .map(|entry| entry.btih)
    }

    pub(super) fn record_validated(
        &mut self,
        accepted_form: crate::declaration::TransportTransferEnvelopeForm,
        envelope: &TransportTransferEnvelope,
    ) {
        if self
            .entries
            .iter()
            .any(|entry| entry.accepted_form == accepted_form && &entry.envelope == envelope)
        {
            return;
        }
        let estimated_bytes = estimated_envelope_payload_bytes(envelope);
        if self.total_estimated_bytes.saturating_add(estimated_bytes)
            > MAX_CACHED_LARGE_ENVELOPE_BYTES
        {
            return;
        }
        self.total_estimated_bytes = self.total_estimated_bytes.saturating_add(estimated_bytes);
        self.entries.push(ValidatedLargeEnvelopeEntry {
            accepted_form,
            envelope: envelope.clone(),
            btih: None,
        });
    }

    pub(super) fn record_btih(
        &mut self,
        accepted_form: crate::declaration::TransportTransferEnvelopeForm,
        envelope: &TransportTransferEnvelope,
        btih: [u8; protocol_products::swarm_locators::BTIH_V1_BYTE_LENGTH],
    ) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.accepted_form == accepted_form && &entry.envelope == envelope)
        {
            entry.btih = Some(btih);
        }
    }
}

pub(super) fn validate_envelope_with_cache<F, G>(
    member: TransportIdentifier,
    op: crate::declaration::TransportOperationKind,
    idempotency_key: StageIdempotencyKey,
    expected_input_form: crate::declaration::TransportTransferEnvelopeForm,
    envelope: &TransportTransferEnvelope,
    lookup_cache: F,
    record_cache: G,
) -> Result<
    (
        Option<[u8; protocol_products::swarm_locators::BTIH_V1_BYTE_LENGTH]>,
        bool,
    ),
    Box<TransportError>,
>
where
    F: FnOnce(
        crate::declaration::TransportTransferEnvelopeForm,
        &TransportTransferEnvelope,
    ) -> Option<Option<[u8; protocol_products::swarm_locators::BTIH_V1_BYTE_LENGTH]>>,
    G: FnOnce(crate::declaration::TransportTransferEnvelopeForm, &TransportTransferEnvelope),
{
    let cache_eligible = is_large_payload_envelope(envelope);
    let cached_lookup = if cache_eligible {
        lookup_cache(expected_input_form, envelope)
    } else {
        None
    };
    if let Some(btih) = cached_lookup {
        return Ok((btih, cache_eligible));
    }
    if let Err(declaration_error) = envelope.validate_receipt(
        crate::declaration::ValidateTransportTransferEnvelopeParams {
            accepted_form: expected_input_form,
        },
    ) {
        return Err(Box::new(TransportError::declaration_validation_refusal(
            crate::error::TransportDeclarationValidationRefusalParams {
                member_identifier: Some(member),
                operation_kind: Some(op),
                idempotency_key: Some(idempotency_key),
                boundary: crate::error::TransportReceiptBoundary::InputEnvelope,
                error: declaration_error,
            },
        )));
    }
    if cache_eligible {
        record_cache(expected_input_form, envelope);
    }
    Ok((None, cache_eligible))
}
