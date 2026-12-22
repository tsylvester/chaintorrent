//! Per-operation deterministic form-descriptor admission helpers for [`super::admit_identity_composition`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor,
    IdentityMemberDeclaration, IdentityOutputFormInheritance, IdentityOutputProperty,
    IdentityOutputSlotForms, IdentityPlanParams, IdentitySlotIdentifier, IdentitySlotRelation,
    PublisherAuthorityBindingFormDescriptor,
};

use super::interface::{
    IdentityAcceptanceReturn, IdentityCompositionRefusal, InternalAcceptanceCheckReturn,
};

pub(super) struct PublisherBindingSlotForms {
    pub(super) binding_form: PublisherAuthorityBindingFormDescriptor,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) handshake_form: HandshakeKeyCommitmentFormDescriptor,
    pub(super) pq_anchor_form: PqKeyCommitmentFormDescriptor,
    pub(super) did_anchor_form: DidDocumentAnchorFormDescriptor,
    pub(super) envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    pub(super) pop_statement_form: PopStatementFormDescriptor,
    pub(super) replay_keying_mode: ReplayKeyingModeIdentifier,
}

pub(super) struct EscrowCommitmentSlotForms {
    pub(super) escrow_form: EscrowIdentityCommitmentFormDescriptor,
    pub(super) deployment_id_form: DeploymentIdFormDescriptor,
    pub(super) escrow_parameter_set_form: ParameterSetDigestFormDescriptor,
    pub(super) upstream_attestation_presence: UpstreamAttestationPresence,
}

pub(super) struct DidConstructionSlotForms {
    pub(super) did_record_form: DidAnchorRecordFormDescriptor,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) did_anchor_form: DidDocumentAnchorFormDescriptor,
    pub(super) pq_anchor_form: PqKeyCommitmentFormDescriptor,
    pub(super) envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
}

pub(super) struct DidVerificationSlotForms {
    pub(super) did_record_form: DidAnchorRecordFormDescriptor,
    pub(super) expected_principal_form: PrincipalIdFormDescriptor,
}

fn require_slot_relation(
    declaration: &IdentityMemberDeclaration,
    relation: IdentitySlotRelation,
) -> InternalAcceptanceCheckReturn {
    if !declaration.required_slot_relations().contains(&relation) {
        return Err(IdentityCompositionRefusal::MissingRequiredSlotRelation { relation });
    }
    Ok(())
}

fn check_principal_form(
    declaration: &IdentityMemberDeclaration,
    plan_params: IdentityPlanParams,
    principal_form: PrincipalIdFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .accepted_principal_forms()
        .contains(&principal_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedPrincipalForm { principal_form });
    }
    let expected_principal_form = plan_params.chain_forms.principal_form();
    if principal_form != expected_principal_form {
        return Err(IdentityCompositionRefusal::PrincipalFormChainMismatch {
            chain_forms: plan_params.chain_forms,
            expected_principal_form,
            actual_principal_form: principal_form,
        });
    }
    Ok(())
}

pub(super) fn admit_publisher_binding(
    declaration: &IdentityMemberDeclaration,
    plan_params: IdentityPlanParams,
    slots: PublisherBindingSlotForms,
) -> IdentityAcceptanceReturn {
    require_slot_relation(
        declaration,
        IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
    )?;
    require_slot_relation(
        declaration,
        IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra,
    )?;
    require_slot_relation(
        declaration,
        IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
    )?;

    let declaration_requires_distinct = declaration
        .required_slot_relations()
        .contains(&IdentitySlotRelation::DistinctCapabilityLayersBound);
    if plan_params.require_distinct_layer_keys && !declaration_requires_distinct {
        return Err(IdentityCompositionRefusal::MissingRequiredSlotRelation {
            relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
        });
    }
    if !plan_params.require_distinct_layer_keys && declaration_requires_distinct {
        return Err(IdentityCompositionRefusal::DistinctLayerKeysRequiredByDeclaration);
    }

    if !declaration
        .accepted_publisher_binding_forms()
        .contains(&slots.binding_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedPublisherBindingForm {
            binding_form: slots.binding_form,
        });
    }
    if slots.binding_form.chain_forms() != plan_params.chain_forms {
        return Err(IdentityCompositionRefusal::BindingFormChainMismatch {
            expected_chain: plan_params.chain_forms,
            binding_form: slots.binding_form,
        });
    }
    check_principal_form(declaration, plan_params, slots.principal_form)?;

    if !declaration
        .accepted_handshake_forms()
        .contains(&slots.handshake_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedHandshakeForm {
            handshake_form: slots.handshake_form,
        });
    }
    match slots.handshake_form {
        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake => {
            if slots
                .binding_form
                .requires_post_quantum_or_hybrid_handshake()
                || !plan_params.allow_launch_stage_ed25519_handshake
            {
                return Err(
                    IdentityCompositionRefusal::LaunchStageHandshakeNotPermitted {
                        chain_forms: plan_params.chain_forms,
                        allow_launch_stage_ed25519_handshake: plan_params
                            .allow_launch_stage_ed25519_handshake,
                    },
                );
            }
        }
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
        | HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => {}
    }

    if !declaration
        .accepted_pq_anchor_forms()
        .contains(&slots.pq_anchor_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedPqAnchorForm {
            pq_anchor_form: slots.pq_anchor_form,
        });
    }
    if !declaration
        .accepted_did_anchor_forms()
        .contains(&slots.did_anchor_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedDidAnchorForm {
            did_anchor_form: slots.did_anchor_form,
        });
    }

    if !declaration
        .accepted_envelope_public_key_forms()
        .contains(&slots.envelope_public_key_form)
    {
        return Err(
            IdentityCompositionRefusal::UnacceptedEnvelopePublicKeyForm {
                envelope_public_key_form: slots.envelope_public_key_form,
            },
        );
    }
    if !declaration
        .accepted_pop_statement_forms()
        .contains(&slots.pop_statement_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedPopStatementForm {
            pop_statement_form: slots.pop_statement_form,
        });
    }
    let envelope_algebra = slots.envelope_public_key_form.envelope_algebra();
    let pop_algebra = slots.pop_statement_form.envelope_algebra();
    if envelope_algebra != pop_algebra {
        return Err(IdentityCompositionRefusal::EnvelopeAndPopAlgebraMismatch {
            envelope_algebra,
            pop_algebra,
        });
    }
    if !declaration
        .accepted_replay_keying_modes()
        .contains(&slots.replay_keying_mode)
    {
        return Err(IdentityCompositionRefusal::UnacceptedReplayKeyingMode {
            replay_keying_mode: slots.replay_keying_mode,
        });
    }

    Ok(IdentityOutputSlotForms::PublisherBound {
        binding_form: slots.binding_form,
        inherited_properties: BTreeSet::from([
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::BoundPrincipal,
                inherited_from_slot: IdentitySlotIdentifier::Principal,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::HandshakeBinding,
                inherited_from_slot: IdentitySlotIdentifier::HandshakeCommitment,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::PostQuantumAnchor,
                inherited_from_slot: IdentitySlotIdentifier::PostQuantumAnchor,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::DidProfile,
                inherited_from_slot: IdentitySlotIdentifier::DidDocument,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::RecipientEnvelope,
                inherited_from_slot: IdentitySlotIdentifier::EnvelopePublicKey,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::RecipientEnvelope,
                inherited_from_slot: IdentitySlotIdentifier::PopStatement,
            },
        ]),
    })
}

pub(super) fn admit_escrow_commitment(
    declaration: &IdentityMemberDeclaration,
    slots: EscrowCommitmentSlotForms,
) -> IdentityAcceptanceReturn {
    require_slot_relation(
        declaration,
        IdentitySlotRelation::EscrowForbidsMaintainerCommitmentAndFinderRights,
    )?;
    if !declaration
        .accepted_escrow_forms()
        .contains(&slots.escrow_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedEscrowForm {
            escrow_form: slots.escrow_form,
        });
    }
    if !declaration
        .accepted_upstream_attestation_presences()
        .contains(&slots.upstream_attestation_presence)
    {
        return Err(
            IdentityCompositionRefusal::UnacceptedUpstreamAttestationPresence {
                upstream_attestation_presence: slots.upstream_attestation_presence,
            },
        );
    }
    match slots.deployment_id_form {
        DeploymentIdFormDescriptor::CanonicalBytes64 => {}
    }
    match slots.escrow_parameter_set_form {
        ParameterSetDigestFormDescriptor::CanonicalBytes64 => {}
    }

    Ok(IdentityOutputSlotForms::EscrowCommitted {
        escrow_form: slots.escrow_form,
        inherited_properties: BTreeSet::from([
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::EscrowDeployment,
                inherited_from_slot: IdentitySlotIdentifier::Deployment,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::EscrowParameterSet,
                inherited_from_slot: IdentitySlotIdentifier::EscrowParameterSet,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::UpstreamAttestation,
                inherited_from_slot: IdentitySlotIdentifier::UpstreamAttestation,
            },
        ]),
    })
}

pub(super) fn admit_did_construction(
    declaration: &IdentityMemberDeclaration,
    plan_params: IdentityPlanParams,
    slots: DidConstructionSlotForms,
) -> IdentityAcceptanceReturn {
    require_slot_relation(
        declaration,
        IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
    )?;
    require_slot_relation(
        declaration,
        IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
    )?;
    if slots.did_record_form.chain_forms() != plan_params.chain_forms {
        return Err(IdentityCompositionRefusal::DidRecordFormChainMismatch {
            expected_chain: plan_params.chain_forms,
            did_record_form: slots.did_record_form,
        });
    }
    if slots.did_record_form.did_document_anchor_form() != slots.did_anchor_form {
        return Err(IdentityCompositionRefusal::DidRecordAnchorFormMismatch {
            did_record_form: slots.did_record_form,
            actual_did_anchor_form: slots.did_anchor_form,
        });
    }
    check_principal_form(declaration, plan_params, slots.principal_form)?;
    if !declaration
        .accepted_did_anchor_forms()
        .contains(&slots.did_anchor_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedDidAnchorForm {
            did_anchor_form: slots.did_anchor_form,
        });
    }
    if !declaration
        .accepted_pq_anchor_forms()
        .contains(&slots.pq_anchor_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedPqAnchorForm {
            pq_anchor_form: slots.pq_anchor_form,
        });
    }
    if !declaration
        .accepted_envelope_public_key_forms()
        .contains(&slots.envelope_public_key_form)
    {
        return Err(
            IdentityCompositionRefusal::UnacceptedEnvelopePublicKeyForm {
                envelope_public_key_form: slots.envelope_public_key_form,
            },
        );
    }

    Ok(IdentityOutputSlotForms::DidConstructed {
        did_record_form: slots.did_record_form,
        inherited_properties: BTreeSet::from([
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::BoundPrincipal,
                inherited_from_slot: IdentitySlotIdentifier::Principal,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::DidProfile,
                inherited_from_slot: IdentitySlotIdentifier::DidDocument,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::PostQuantumAnchor,
                inherited_from_slot: IdentitySlotIdentifier::PostQuantumAnchor,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::RecipientEnvelope,
                inherited_from_slot: IdentitySlotIdentifier::EnvelopePublicKey,
            },
        ]),
    })
}

pub(super) fn admit_did_verification(
    declaration: &IdentityMemberDeclaration,
    plan_params: IdentityPlanParams,
    slots: DidVerificationSlotForms,
) -> IdentityAcceptanceReturn {
    require_slot_relation(
        declaration,
        IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
    )?;
    require_slot_relation(
        declaration,
        IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
    )?;
    if slots.did_record_form.chain_forms() != plan_params.chain_forms {
        return Err(IdentityCompositionRefusal::DidRecordFormChainMismatch {
            expected_chain: plan_params.chain_forms,
            did_record_form: slots.did_record_form,
        });
    }
    let did_anchor_form = slots.did_record_form.did_document_anchor_form();
    if !declaration
        .accepted_did_anchor_forms()
        .contains(&did_anchor_form)
    {
        return Err(IdentityCompositionRefusal::UnacceptedDidAnchorForm { did_anchor_form });
    }
    check_principal_form(declaration, plan_params, slots.expected_principal_form)?;

    Ok(IdentityOutputSlotForms::DidVerified {
        did_record_form: slots.did_record_form,
        inherited_properties: BTreeSet::from([
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::BoundPrincipal,
                inherited_from_slot: IdentitySlotIdentifier::Principal,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::DidProfile,
                inherited_from_slot: IdentitySlotIdentifier::DidDocument,
            },
        ]),
    })
}
