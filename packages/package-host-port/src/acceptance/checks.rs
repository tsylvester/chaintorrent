//! Pure deterministic declaration, boundary-policy, plan-parameter, input-slot direction, and cross-slot relation checks for [`super::accept_package_host`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKeyNarrowing;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    ClientEvidenceAliasFormDescriptor, LoopbackRegistryFormDescriptor, NAMESPACE_ID_BYTE_LENGTH,
    PackageHostCrossSlotRelation, PackageHostInputSlot, PackageHostOperationKind,
    PackageHostOutputFormBundle, PackageHostOutputSlot, PortablePackumentFormDescriptor,
};

use super::interface::{
    PackageHostAcceptanceParams, PackageHostAcceptancePayload, PackageHostAcceptanceReturn,
    PackageHostAcceptedForms, PackageHostCompositionRefusal, PackageHostRejectedInputForm,
};

pub(super) fn evaluate_package_host(
    params: PackageHostAcceptanceParams,
    payload: PackageHostAcceptancePayload<'_>,
) -> PackageHostAcceptanceReturn {
    let declared_namespace = payload.declaration.namespace();
    let declared_namespace_id = declared_namespace.namespace_id_bytes32();
    if params.expected_namespace_id == [0_u8; NAMESPACE_ID_BYTE_LENGTH]
        || params.expected_namespace_id != declared_namespace_id
    {
        return Err(PackageHostCompositionRefusal::NamespaceBindingMismatch {
            declared_namespace,
            declared_namespace_id,
            expected_namespace_id: params.expected_namespace_id,
        });
    }

    if &params.expected_inner_selections != payload.declaration.fixed_inner_selections() {
        return Err(
            PackageHostCompositionRefusal::InnerCollaboratorSetMismatch {
                declared_inner_selections: payload.declaration.fixed_inner_selections().clone(),
                expected_inner_selections: params.expected_inner_selections,
            },
        );
    }

    for (&slot, &offered_form) in &payload.offered_single_use_forms {
        let declared_slot_form = payload
            .declaration
            .declared_single_use_slot_forms()
            .get(&slot)
            .copied()
            .flatten();
        if declared_slot_form != Some(offered_form)
            || slot.single_use_form_descriptor() != Some(offered_form)
        {
            return Err(
                PackageHostCompositionRefusal::DisallowedSingleUseSlotBinding {
                    slot,
                    offered_form,
                    payload_kind: offered_form.payload_kind(),
                    secret_custody_class: offered_form.custody_class(),
                },
            );
        }
    }

    let admitted_execution_key = match payload.stage_idempotency_key {
        None => None,
        Some(stage_key) => match stage_key.into_narrowing() {
            StageIdempotencyKeyNarrowing::SagaRun(saga_key) => {
                return Err(
                    PackageHostCompositionRefusal::DisallowedIdempotencyKeyScope {
                        actual_scope: saga_key.scope_kind(),
                    },
                );
            }
            StageIdempotencyKeyNarrowing::Execution(execution_key) => {
                if !payload.declaration.admits_execution_key(&execution_key) {
                    return Err(
                        PackageHostCompositionRefusal::DisallowedIdempotencyKeyScope {
                            actual_scope: execution_key.scope_kind(),
                        },
                    );
                }
                Some(execution_key)
            }
        },
    };

    let min_declared_ceiling = payload.declaration.min_pre_parse_ceiling();
    let max_declared_ceiling = payload.declaration.max_pre_parse_ceiling();
    if params.plan_params.pre_parse_ceiling < min_declared_ceiling
        || params.plan_params.pre_parse_ceiling > max_declared_ceiling
    {
        return Err(
            PackageHostCompositionRefusal::PreParseCeilingOutsideDeclarationRange {
                requested_ceiling: params.plan_params.pre_parse_ceiling,
                min_declared_ceiling,
                max_declared_ceiling,
            },
        );
    }

    let disclosure_admitted = match params.plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => true,
        PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => false,
    };
    let scheme_admitted = match params.plan_params.commitment_scheme {
        CommitmentSchemeId::CtMerkle512_4kV1 => {
            payload
                .declaration
                .accepted_commitment_schemes()
                .contains(&params.plan_params.commitment_scheme)
                && payload
                    .declaration
                    .accepted_deployment_id_forms()
                    .contains(&params.plan_params.deployment_id_form)
        }
        CommitmentSchemeId::Blake3Bao1k => false,
    };
    if !disclosure_admitted || !scheme_admitted {
        return Err(
            PackageHostCompositionRefusal::PlaintextCommitmentPolicyViolation {
                disclosure_mode: params.plaintext_disclosure_mode,
                commitment_scheme: params.plan_params.commitment_scheme,
            },
        );
    }

    if !payload
        .declaration
        .admitted_evidence_policies()
        .contains(&params.plan_params.evidence_policy)
    {
        return Err(
            PackageHostCompositionRefusal::UnadmittedAliasEvidencePolicy {
                requested_policy: params.plan_params.evidence_policy,
                admitted_policies: payload.declaration.admitted_evidence_policies().clone(),
            },
        );
    }

    let (loopback_namespace, loopback_authority_scope, descriptor_ceiling) =
        match payload.input_forms.loopback_request {
            LoopbackRegistryFormDescriptor::InboundRequest {
                namespace,
                authority_scope,
                pre_parse_ceiling,
            } => (namespace, authority_scope, pre_parse_ceiling),
            LoopbackRegistryFormDescriptor::OutboundResponse { .. } => {
                let rejected_form =
                    PackageHostRejectedInputForm::Loopback(payload.input_forms.loopback_request);
                return Err(
                    PackageHostCompositionRefusal::InvalidInputSlotFormDirection {
                        slot: rejected_form.input_slot(),
                        rejected_form,
                    },
                );
            }
        };

    let (alias_namespace, descriptor_policy, alias_commitment_scheme, alias_deployment_id_form) =
        match payload.input_forms.alias_lookup {
            ClientEvidenceAliasFormDescriptor::LookupQuery {
                namespace,
                evidence_policy,
                commitment_scheme,
                deployment_id_form,
            } => (
                namespace,
                evidence_policy,
                commitment_scheme,
                deployment_id_form,
            ),
            ClientEvidenceAliasFormDescriptor::ResolutionRecord { .. } => {
                let rejected_form = PackageHostRejectedInputForm::ClientEvidenceAlias(
                    payload.input_forms.alias_lookup,
                );
                return Err(
                    PackageHostCompositionRefusal::InvalidInputSlotFormDirection {
                        slot: rejected_form.input_slot(),
                        rejected_form,
                    },
                );
            }
        };

    let (
        packument_namespace,
        packument_metadata_store_policy,
        packument_dist_tags_trust,
        descriptor_availability,
        packument_commitment_scheme,
        packument_deployment_id_form,
    ) = match payload.input_forms.packument_input {
        PortablePackumentFormDescriptor::SynthesisInput {
            namespace,
            metadata_store_policy,
            dist_tags_trust,
            upstream_availability,
            commitment_scheme,
            deployment_id_form,
        } => (
            namespace,
            metadata_store_policy,
            dist_tags_trust,
            upstream_availability,
            commitment_scheme,
            deployment_id_form,
        ),
        PortablePackumentFormDescriptor::AssembledPackument { .. } => {
            let rejected_form = PackageHostRejectedInputForm::PortablePackument(
                payload.input_forms.packument_input,
            );
            return Err(
                PackageHostCompositionRefusal::InvalidInputSlotFormDirection {
                    slot: rejected_form.input_slot(),
                    rejected_form,
                },
            );
        }
    };

    if descriptor_ceiling != params.plan_params.pre_parse_ceiling {
        return Err(PackageHostCompositionRefusal::LoopbackCeilingMismatch {
            plan_ceiling: params.plan_params.pre_parse_ceiling,
            descriptor_ceiling,
        });
    }

    if alias_commitment_scheme != params.plan_params.commitment_scheme {
        return Err(
            PackageHostCompositionRefusal::SlotCommitmentSchemeMismatch {
                slot: PackageHostInputSlot::AliasLookupQuery,
                violated_relation:
                    PackageHostCrossSlotRelation::PlaintextCtMerkle512CommitmentAgreement,
                expected_scheme: params.plan_params.commitment_scheme,
                actual_scheme: alias_commitment_scheme,
            },
        );
    }

    if packument_commitment_scheme != params.plan_params.commitment_scheme {
        return Err(
            PackageHostCompositionRefusal::SlotCommitmentSchemeMismatch {
                slot: PackageHostInputSlot::PackumentSynthesisInput,
                violated_relation:
                    PackageHostCrossSlotRelation::PlaintextCtMerkle512CommitmentAgreement,
                expected_scheme: params.plan_params.commitment_scheme,
                actual_scheme: packument_commitment_scheme,
            },
        );
    }

    if descriptor_policy != params.plan_params.evidence_policy {
        return Err(PackageHostCompositionRefusal::SlotEvidencePolicyMismatch {
            violated_relation: PackageHostCrossSlotRelation::EvidencePolicyAgreement,
            plan_policy: params.plan_params.evidence_policy,
            descriptor_policy,
        });
    }

    if descriptor_availability != params.plan_params.upstream_availability {
        return Err(
            PackageHostCompositionRefusal::PackumentAvailabilityMismatch {
                violated_relation:
                    PackageHostCrossSlotRelation::ZeroMetadataStorePortabilityAgreement,
                plan_availability: params.plan_params.upstream_availability,
                descriptor_availability,
            },
        );
    }

    let (active_input_slot, active_output_slot) = match params.plan_params.operation_kind {
        PackageHostOperationKind::ServeLoopbackRequest => (
            PackageHostInputSlot::LoopbackInboundRequest,
            PackageHostOutputSlot::LoopbackOutboundResponse,
        ),
        PackageHostOperationKind::ResolveClientEvidenceAlias => (
            PackageHostInputSlot::AliasLookupQuery,
            PackageHostOutputSlot::AliasResolutionRecord,
        ),
        PackageHostOperationKind::SynthesizePortablePackument => (
            PackageHostInputSlot::PackumentSynthesisInput,
            PackageHostOutputSlot::AssembledPortablePackument,
        ),
    };

    let output_forms = PackageHostOutputFormBundle {
        loopback_response: LoopbackRegistryFormDescriptor::OutboundResponse {
            namespace: loopback_namespace,
            authority_scope: loopback_authority_scope,
        },
        alias_resolution: ClientEvidenceAliasFormDescriptor::ResolutionRecord {
            namespace: alias_namespace,
            evidence_policy: descriptor_policy,
            commitment_scheme: alias_commitment_scheme,
            deployment_id_form: alias_deployment_id_form,
        },
        assembled_packument: PortablePackumentFormDescriptor::AssembledPackument {
            namespace: packument_namespace,
            metadata_store_policy: packument_metadata_store_policy,
            dist_tags_trust: packument_dist_tags_trust,
            upstream_availability: descriptor_availability,
            commitment_scheme: packument_commitment_scheme,
            deployment_id_form: packument_deployment_id_form,
        },
    };

    Ok(PackageHostAcceptedForms {
        member_identifier: payload.declaration.identifier(),
        operation_kind: params.plan_params.operation_kind,
        active_input_slot,
        active_output_slot,
        output_forms,
        output_inheritances: payload.declaration.output_inheritances().clone(),
        verified_relations: payload.declaration.cross_slot_relations().clone(),
        fixed_inner_selections: payload.declaration.fixed_inner_selections().clone(),
        effect_posture: payload.declaration.effect_posture(),
        crash_repetition: payload.declaration.crash_repetition(),
        admitted_execution_key,
    })
}
