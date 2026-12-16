//! Deterministic pre-execution [`DeliveryProofSlotProfile`] resolution for [`DeliveryProofMemberDeclaration`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUsePayloadKind};
use protocol_products::credential_forms::{
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};

use super::interface::{
    DeliveryProofChainingMode, DeliveryProofCollaboratorRole, DeliveryProofCrossSlotRelation,
    DeliveryProofInheritedProperty, DeliveryProofInputSlot, DeliveryProofOperationKind,
};
use super::interface_declarations::{
    DeliveryProofAuthorSecretSlotExpectation, DeliveryProofCollaboratorExpectation,
    DeliveryProofCrossSlotConstraint, DeliveryProofDeclarationError,
    DeliveryProofMemberDeclaration, DeliveryProofOutputForm, DeliveryProofOutputInheritance,
    DeliveryProofSlotProfile, DeliveryProofSlotProfileReturn, DeliveryProofStagePlanParams,
    DeliveryProofWitnessSlotExpectation, DeliveryProofWrapCoinsSlotExpectation,
};
use super::member_declaration_params::{
    secret_key_max_encoded_bytes, witness_max_encoded_bytes, wrap_coins_max_encoded_bytes,
};

fn build_collaborator_expectations(
    operation: DeliveryProofOperationKind,
) -> BTreeSet<DeliveryProofCollaboratorExpectation> {
    let requires_entropy = operation.requires_entropy();
    BTreeSet::from([
        DeliveryProofCollaboratorExpectation {
            role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
            required_for_operation: requires_entropy,
        },
        DeliveryProofCollaboratorExpectation {
            role: DeliveryProofCollaboratorRole::TranscriptDigestAndXof,
            required_for_operation: true,
        },
        DeliveryProofCollaboratorExpectation {
            role: DeliveryProofCollaboratorRole::CanonicalChainForms,
            required_for_operation: true,
        },
        DeliveryProofCollaboratorExpectation {
            role: DeliveryProofCollaboratorRole::CredentialKemSlot,
            required_for_operation: true,
        },
        DeliveryProofCollaboratorExpectation {
            role: DeliveryProofCollaboratorRole::RecipientEnvelopeSlot,
            required_for_operation: true,
        },
        DeliveryProofCollaboratorExpectation {
            role: DeliveryProofCollaboratorRole::LedgerVerifierSlot,
            required_for_operation: true,
        },
    ])
}

fn build_output_inheritance() -> BTreeSet<DeliveryProofOutputInheritance> {
    BTreeSet::from([
        DeliveryProofOutputInheritance {
            property: DeliveryProofInheritedProperty::StatementVersion,
            source_slot: DeliveryProofInputSlot::DeliveryStatement,
        },
        DeliveryProofOutputInheritance {
            property: DeliveryProofInheritedProperty::VerifierForm,
            source_slot: DeliveryProofInputSlot::DeliveryStatement,
        },
        DeliveryProofOutputInheritance {
            property: DeliveryProofInheritedProperty::DeliveryPurpose,
            source_slot: DeliveryProofInputSlot::DeliveryStatement,
        },
        DeliveryProofOutputInheritance {
            property: DeliveryProofInheritedProperty::CredentialForm,
            source_slot: DeliveryProofInputSlot::ParameterSet,
        },
        DeliveryProofOutputInheritance {
            property: DeliveryProofInheritedProperty::EnvelopeAlgebra,
            source_slot: DeliveryProofInputSlot::DeliveryStatement,
        },
        DeliveryProofOutputInheritance {
            property: DeliveryProofInheritedProperty::ChainAddressingWidths,
            source_slot: DeliveryProofInputSlot::DeliveryStatement,
        },
        DeliveryProofOutputInheritance {
            property: DeliveryProofInheritedProperty::SharedT3ContextPresence,
            source_slot: DeliveryProofInputSlot::DeliveryStatement,
        },
    ])
}

impl DeliveryProofMemberDeclaration {
    /// Resolves the complete static [`DeliveryProofSlotProfile`] for `plan_params` without inspecting runtime payload bytes (`CD-01`, `CD-02`, `CR-09`, `S32`, `X31`).
    pub fn resolve_slot_profile(
        &self,
        plan_params: DeliveryProofStagePlanParams,
    ) -> DeliveryProofSlotProfileReturn {
        if !self.admits_verifier_form(plan_params.verifier_form) {
            return Err(DeliveryProofDeclarationError::UnadmittedVerifierForm {
                identifier: self.identifier(),
                verifier_form: plan_params.verifier_form,
            });
        }
        if !self.admits_credential_form(plan_params.credential_form) {
            return Err(DeliveryProofDeclarationError::UnadmittedCredentialForm {
                identifier: self.identifier(),
                credential_form: plan_params.credential_form,
            });
        }
        if !plan_params
            .verifier_form
            .admits_credential_form(plan_params.credential_form)
        {
            return Err(
                DeliveryProofDeclarationError::IncompatibleVerifierAndCredentialForm {
                    verifier_form: plan_params.verifier_form,
                    credential_form: plan_params.credential_form,
                },
            );
        }
        if !self.admits_chain_forms(plan_params.chain_forms) {
            return Err(DeliveryProofDeclarationError::UnadmittedChainForms {
                identifier: self.identifier(),
                chain_forms: plan_params.chain_forms,
            });
        }
        let identity_scope = plan_params.credential_form.identity_scope();
        let grant_checks_scope = match plan_params.operation {
            DeliveryProofOperationKind::ProveTransfer | DeliveryProofOperationKind::Verify => true,
            DeliveryProofOperationKind::ProveMint => false,
        };
        if grant_checks_scope
            && plan_params.purpose == DeliveryPurpose::Grant
            && !plan_params.credential_form.admits_holder_assisted_grant()
        {
            return Err(
                DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
                    credential_form: plan_params.credential_form,
                    identity_scope,
                },
            );
        }
        if !plan_params
            .operation
            .admits_purpose(plan_params.purpose, identity_scope)
        {
            return Err(
                DeliveryProofDeclarationError::DisallowedPurposeForOperation {
                    operation: plan_params.operation,
                    purpose: plan_params.purpose,
                },
            );
        }

        let parameter_set_form =
            ParameterSetFormDescriptor::from_credential_form(plan_params.credential_form);
        let statement_form = DeliveryStatementFormDescriptor::resolve(
            plan_params.verifier_form,
            plan_params.credential_form,
            plan_params.purpose,
        )
        .map_err(DeliveryProofDeclarationError::DeliveryStatements)?;
        let proof_form = statement_form.expected_proof_form();
        let recipient_public_key_form = statement_form.recipient_public_key_form();
        let envelope_form =
            EnvelopeProductFormDescriptor::from_credential_form(plan_params.credential_form);
        let principal_form = plan_params.chain_forms.principal_form();
        let entitlement_form = plan_params.chain_forms.entitlement_form();
        let interval_forms = self.interval_forms_for_purpose(plan_params.purpose);
        let chains_previous_envelope = statement_form.chains_previous_envelope();
        let carries_shared_t3_context_digest = statement_form.carries_shared_t3_context_digest();
        let collaborator_expectations = build_collaborator_expectations(plan_params.operation);
        let crash_repetition_policy = self.crash_repetition_for_operation(plan_params.operation);
        let output_inheritance = build_output_inheritance();

        match plan_params.operation {
            DeliveryProofOperationKind::ProveMint | DeliveryProofOperationKind::ProveTransfer => {
                let witness_form = ReissueWitnessFormDescriptor::resolve(
                    plan_params.credential_form,
                    plan_params.purpose.witness_origin(),
                );
                let witness_slot = Some(DeliveryProofWitnessSlotExpectation {
                    witness_form,
                    single_use_scope: witness_form.identity_scope().to_single_use_scope(),
                    payload_kind: SingleUsePayloadKind::Secret,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                    custody_class: SecretCustodyClass::MemoryOnly,
                    commit_mode: SingleUseCommitMode::OutputEmission,
                    max_encoded_bytes: witness_max_encoded_bytes(witness_form),
                });
                let wrap_coins_form = WrapCoinsFormDescriptor::from_envelope_form(envelope_form);
                let wrap_coins_slot = Some(DeliveryProofWrapCoinsSlotExpectation {
                    wrap_coins_form,
                    single_use_scope: wrap_coins_form.single_use_scope(),
                    payload_kind: SingleUsePayloadKind::Secret,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                    custody_class: SecretCustodyClass::MemoryOnly,
                    commit_mode: SingleUseCommitMode::OutputEmission,
                    max_encoded_bytes: wrap_coins_max_encoded_bytes(wrap_coins_form),
                });
                let mut cross_slot_constraints = BTreeSet::from([
                    DeliveryProofCrossSlotConstraint {
                        relation: DeliveryProofCrossSlotRelation::ParameterSetDigestEquality,
                        primary_slot: DeliveryProofInputSlot::ParameterSet,
                        secondary_slot: DeliveryProofInputSlot::DeliveryStatement,
                    },
                    DeliveryProofCrossSlotConstraint {
                        relation:
                            DeliveryProofCrossSlotRelation::WitnessCredentialAndOriginAgreement,
                        primary_slot: DeliveryProofInputSlot::SingleUseWitness,
                        secondary_slot: DeliveryProofInputSlot::DeliveryStatement,
                    },
                    DeliveryProofCrossSlotConstraint {
                        relation: DeliveryProofCrossSlotRelation::WrapCoinsNewEnvelopeConsistency,
                        primary_slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                        secondary_slot: DeliveryProofInputSlot::DeliveryStatement,
                    },
                ]);

                let author_secret_key_slot = match (plan_params.operation, self.chaining_mode()) {
                    (DeliveryProofOperationKind::ProveMint, _)
                    | (
                        DeliveryProofOperationKind::ProveTransfer,
                        DeliveryProofChainingMode::OneStepUnchainedEn,
                    )
                    | (DeliveryProofOperationKind::Verify, _) => None,
                    (
                        DeliveryProofOperationKind::ProveTransfer,
                        DeliveryProofChainingMode::ConjunctiveHybridSharedT3Context
                        | DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer,
                    ) => {
                        let secret_key_form = self.author_secret_key_form_on_transfer().ok_or(
                            DeliveryProofDeclarationError::DeclarationConstructionMismatch {
                                identifier: self.identifier(),
                            },
                        )?;
                        cross_slot_constraints.insert(DeliveryProofCrossSlotConstraint {
                            relation: DeliveryProofCrossSlotRelation::AuthorSecretPreviousEnvelopeConsistency,
                            primary_slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                            secondary_slot: DeliveryProofInputSlot::DeliveryStatement,
                        });
                        Some(DeliveryProofAuthorSecretSlotExpectation {
                            secret_key_form,
                            material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                            custody_class: SecretCustodyClass::CustodyProtected,
                            max_encoded_bytes: secret_key_max_encoded_bytes(secret_key_form),
                        })
                    }
                };

                Ok(DeliveryProofSlotProfile {
                    member_identifier: self.identifier(),
                    plan_params,
                    parameter_set_form,
                    statement_form,
                    recipient_public_key_form,
                    envelope_form,
                    principal_form,
                    entitlement_form,
                    interval_forms,
                    chains_previous_envelope,
                    carries_shared_t3_context_digest,
                    witness_slot,
                    wrap_coins_slot,
                    author_secret_key_slot,
                    delivery_proof_input_form: None,
                    cross_slot_constraints,
                    collaborator_expectations,
                    crash_repetition_policy,
                    output_form: DeliveryProofOutputForm::EmittedDeliveryProof {
                        proof_form,
                        statement_form,
                        credential_form: plan_params.credential_form,
                        chain_forms: plan_params.chain_forms,
                    },
                    output_inheritance,
                })
            }
            DeliveryProofOperationKind::Verify => {
                let cross_slot_constraints = BTreeSet::from([
                    DeliveryProofCrossSlotConstraint {
                        relation: DeliveryProofCrossSlotRelation::ParameterSetDigestEquality,
                        primary_slot: DeliveryProofInputSlot::ParameterSet,
                        secondary_slot: DeliveryProofInputSlot::DeliveryStatement,
                    },
                    DeliveryProofCrossSlotConstraint {
                        relation: DeliveryProofCrossSlotRelation::StatementAndProofBinding,
                        primary_slot: DeliveryProofInputSlot::DeliveryStatement,
                        secondary_slot: DeliveryProofInputSlot::DeliveryProof,
                    },
                ]);
                Ok(DeliveryProofSlotProfile {
                    member_identifier: self.identifier(),
                    plan_params,
                    parameter_set_form,
                    statement_form,
                    recipient_public_key_form,
                    envelope_form,
                    principal_form,
                    entitlement_form,
                    interval_forms,
                    chains_previous_envelope,
                    carries_shared_t3_context_digest,
                    witness_slot: None,
                    wrap_coins_slot: None,
                    author_secret_key_slot: None,
                    delivery_proof_input_form: Some(proof_form),
                    cross_slot_constraints,
                    collaborator_expectations,
                    crash_repetition_policy,
                    output_form: DeliveryProofOutputForm::VerifiedDelivery {
                        statement_form,
                        proof_form,
                        credential_form: plan_params.credential_form,
                        chain_forms: plan_params.chain_forms,
                    },
                    output_inheritance,
                })
            }
        }
    }
}
