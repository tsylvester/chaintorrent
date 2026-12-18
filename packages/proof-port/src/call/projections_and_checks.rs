//! Parameter error-context projection, secret-free `Debug` / `Display` / `PartialEq` implementations, exhaustive composition-refusal mapping, and fail-closed post-dispatch output verification for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{
    MIN_SINGLE_USE_BYTE_LENGTH, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;

use crate::acceptance::{DeliveryProofAcceptedForms, DeliveryProofCompositionRefusal};
use crate::declaration::{
    DeliveryProofCrossSlotRelation, DeliveryProofDeclarationError, DeliveryProofInputFormSet,
    DeliveryProofInputSlot, DeliveryProofOperationKind, DeliveryProofStagePlanParams,
};
use crate::error::{
    DeliveryProofErrorContext, DeliveryProofSlotFormDescriptor,
    DeliveryProofUnconsumedInputDescriptors, DeliveryProofUnconsumedInputs,
};
use crate::port::{DeliveryProofOperationOutput, VerifiedDeliveryBinding};

use super::interface::{
    DeliveryProofCallDeps, DeliveryProofCallParams, DeliveryProofCallPayload,
    DeliveryProofRegisteredMember, InternalPostDispatchCheckReturn, ReceiptFormRefusalProjection,
};

impl DeliveryProofCallParams {
    /// Projects all four stage context fields directly into [`DeliveryProofErrorContext`] without allocation (`CR-09`).
    #[must_use]
    pub const fn error_context(self) -> DeliveryProofErrorContext {
        DeliveryProofErrorContext {
            member_identifier: Some(self.identifier),
            operation: Some(self.plan_params.operation),
            purpose: Some(self.plan_params.purpose),
            verifier_form: Some(self.plan_params.verifier_form),
        }
    }
}

impl Debug for DeliveryProofRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryProofRegisteredMember")
            .field("declaration", &self.declaration)
            .field("port", &"<dyn IDeliveryProofPort>")
            .finish()
    }
}

impl Debug for DeliveryProofCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryProofCallDeps")
            .field("members", &self.members)
            .finish()
    }
}

impl DeliveryProofCallPayload {
    /// Projects the [`DeliveryProofOperationKind`] targeted by `self.envelope` without consuming `self`.
    #[must_use]
    pub const fn operation_kind(&self) -> DeliveryProofOperationKind {
        self.envelope.operation_kind()
    }

    /// Projects the closed [`DeliveryProofInputFormSet`] across `self.envelope` without decoding bytes or consuming `self`.
    #[must_use]
    pub fn input_form_set(&self) -> DeliveryProofInputFormSet {
        self.envelope.input_form_set()
    }

    /// Projects non-consuming [`DeliveryProofUnconsumedInputDescriptors`] for `self.envelope`.
    #[must_use]
    pub fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        self.envelope.unconsumed_input_descriptors()
    }

    /// Consumes `self`, drops `self.context`, and moves unconsumed single-use proving wrappers intact into [`DeliveryProofUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        let Self {
            context: _,
            envelope,
        } = self;
        envelope.into_unconsumed_inputs()
    }
}

impl Debug for DeliveryProofCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryProofCallPayload")
            .field("context", &self.context)
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for DeliveryProofCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DeliveryProofCallPayload(idempotency_scope={}, issued_at_unix_millis={}, has_input_fingerprint={}, envelope={})",
            self.context.idempotency_key.scope_kind().name(),
            self.context.idempotency_key.issued_at_unix_millis(),
            self.context.input_fingerprint.is_some(),
            self.envelope,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for DeliveryProofCallPayload {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for DeliveryProofCallPayload {}

const fn project_stage_declaration_error(
    error: &DeliveryProofDeclarationError,
) -> ReceiptFormRefusalProjection {
    match error {
        DeliveryProofDeclarationError::EmptyAdmittedFormSet { slot, .. } => {
            ReceiptFormRefusalProjection {
                expected_slot: *slot,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
            }
        }
        DeliveryProofDeclarationError::UnadmittedCredentialForm { .. }
        | DeliveryProofDeclarationError::DeclarationCapabilityMismatch { .. } => {
            ReceiptFormRefusalProjection {
                expected_slot: DeliveryProofInputSlot::ParameterSet,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
            }
        }
        DeliveryProofDeclarationError::IncompatibleVerifierAndCredentialForm { .. } => {
            ReceiptFormRefusalProjection {
                expected_slot: DeliveryProofInputSlot::DeliveryStatement,
                violated_relation: Some(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
                expected_form: None,
                actual_form: None,
            }
        }
        DeliveryProofDeclarationError::DeliveryStatements(_)
        | DeliveryProofDeclarationError::UnknownIdentifierName { .. }
        | DeliveryProofDeclarationError::UnknownWireCode { .. }
        | DeliveryProofDeclarationError::NonUnitLnp22NormRelaxation { .. }
        | DeliveryProofDeclarationError::NonUnitLnp22NormSlack { .. }
        | DeliveryProofDeclarationError::InvalidLnp22FiatShamirRoundCount { .. }
        | DeliveryProofDeclarationError::InvalidLnp22ChallengeDigestBits { .. }
        | DeliveryProofDeclarationError::OuterParallelRepetitionForbidden { .. }
        | DeliveryProofDeclarationError::MissingLnp22SoundnessProfile { .. }
        | DeliveryProofDeclarationError::UnexpectedLnp22SoundnessProfile { .. }
        | DeliveryProofDeclarationError::NonRecipientEnvelopeAlgebra { .. }
        | DeliveryProofDeclarationError::DeclarationConstructionMismatch { .. }
        | DeliveryProofDeclarationError::DeclarationCollaboratorMismatch { .. }
        | DeliveryProofDeclarationError::UnadmittedVerifierForm { .. }
        | DeliveryProofDeclarationError::UnadmittedChainForms { .. }
        | DeliveryProofDeclarationError::DisallowedPurposeForOperation { .. }
        | DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope { .. } => {
            ReceiptFormRefusalProjection {
                expected_slot: DeliveryProofInputSlot::DeliveryStatement,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
            }
        }
    }
}

pub(super) const fn project_composition_refusal(
    refusal: &DeliveryProofCompositionRefusal,
) -> ReceiptFormRefusalProjection {
    match refusal {
        DeliveryProofCompositionRefusal::StageDeclaration(error) => {
            project_stage_declaration_error(error)
        }
        DeliveryProofCompositionRefusal::ParameterSetFormMismatch {
            expected_form,
            actual_form,
        } => ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::ParameterSet,
            violated_relation: Some(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
            expected_form: Some(DeliveryProofSlotFormDescriptor::ParameterSet(
                *expected_form,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::ParameterSet(*actual_form)),
        },
        DeliveryProofCompositionRefusal::DeliveryStatementFormMismatch {
            expected_form,
            actual_form,
        } => ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::DeliveryStatement,
            violated_relation: None,
            expected_form: Some(DeliveryProofSlotFormDescriptor::DeliveryStatement(
                *expected_form,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::DeliveryStatement(
                *actual_form,
            )),
        },
        DeliveryProofCompositionRefusal::PrincipalFormMismatch { .. }
        | DeliveryProofCompositionRefusal::EntitlementFormMismatch { .. }
        | DeliveryProofCompositionRefusal::IntervalSlotFormsMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch { .. } => {
            ReceiptFormRefusalProjection {
                expected_slot: DeliveryProofInputSlot::DeliveryStatement,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
            }
        }
        DeliveryProofCompositionRefusal::MissingRequiredInputSlot { slot, .. }
        | DeliveryProofCompositionRefusal::UnexpectedInputSlot { slot, .. }
        | DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra { slot, .. }
        | DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds { slot, .. } => {
            ReceiptFormRefusalProjection {
                expected_slot: *slot,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
            }
        }
        DeliveryProofCompositionRefusal::WitnessFormMismatch {
            expected_form,
            actual_form,
        } => ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::SingleUseWitness,
            violated_relation: Some(
                DeliveryProofCrossSlotRelation::WitnessCredentialAndOriginAgreement,
            ),
            expected_form: Some(DeliveryProofSlotFormDescriptor::ReissueWitness(
                *expected_form,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::ReissueWitness(
                *actual_form,
            )),
        },
        DeliveryProofCompositionRefusal::WrapCoinsFormMismatch {
            expected_form,
            actual_form,
        } => ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::SingleUseWrapCoins,
            violated_relation: Some(
                DeliveryProofCrossSlotRelation::WrapCoinsNewEnvelopeConsistency,
            ),
            expected_form: Some(DeliveryProofSlotFormDescriptor::WrapCoins(*expected_form)),
            actual_form: Some(DeliveryProofSlotFormDescriptor::WrapCoins(*actual_form)),
        },
        DeliveryProofCompositionRefusal::AuthorSecretKeyFormMismatch {
            expected_form,
            actual_form,
        } => ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
            violated_relation: Some(
                DeliveryProofCrossSlotRelation::AuthorSecretPreviousEnvelopeConsistency,
            ),
            expected_form: Some(DeliveryProofSlotFormDescriptor::AuthorEnvelopeSecretKey(
                *expected_form,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::AuthorEnvelopeSecretKey(
                *actual_form,
            )),
        },
        DeliveryProofCompositionRefusal::DeliveryProofFormMismatch {
            expected_form,
            actual_form,
        } => ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::DeliveryProof,
            violated_relation: Some(DeliveryProofCrossSlotRelation::StatementAndProofBinding),
            expected_form: Some(DeliveryProofSlotFormDescriptor::DeliveryProof(
                *expected_form,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::DeliveryProof(*actual_form)),
        },
        DeliveryProofCompositionRefusal::SingleUseWrapperDescriptorMismatch {
            slot,
            expected_descriptor,
            actual_descriptor,
        } => ReceiptFormRefusalProjection {
            expected_slot: *slot,
            violated_relation: None,
            expected_form: Some(DeliveryProofSlotFormDescriptor::SingleUseCustody(
                *expected_descriptor,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::SingleUseCustody(
                *actual_descriptor,
            )),
        },
        DeliveryProofCompositionRefusal::AuthorSecretDescriptorMismatch {
            expected_descriptor,
            actual_descriptor,
        } => ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
            violated_relation: None,
            expected_form: Some(DeliveryProofSlotFormDescriptor::SecretEnvelope(
                *expected_descriptor,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::SecretEnvelope(
                *actual_descriptor,
            )),
        },
        DeliveryProofCompositionRefusal::CompanionKemMismatch { .. } => {
            ReceiptFormRefusalProjection {
                expected_slot: DeliveryProofInputSlot::ParameterSet,
                violated_relation: Some(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
                expected_form: None,
                actual_form: None,
            }
        }
    }
}

fn verify_single_use_commit_receipt(
    slot: DeliveryProofInputSlot,
    relation: DeliveryProofCrossSlotRelation,
    max_encoded_bytes: usize,
    expected_commit_mode: SingleUseCommitMode,
    expected_for_len: SingleUseFormDescriptor,
    accepted_wrapper_descriptor: Option<SingleUseFormDescriptor>,
    receipt: SingleUseCommitReceipt,
) -> InternalPostDispatchCheckReturn {
    let actual_descriptor = receipt.form_descriptor;
    let actual_bytes = actual_descriptor.declared_byte_length();
    let wrapper_custody_matches = match accepted_wrapper_descriptor {
        None => true,
        Some(accepted) => {
            actual_descriptor.scope() == accepted.scope()
                && actual_descriptor.payload_kind() == accepted.payload_kind()
                && actual_descriptor.material_kind() == accepted.material_kind()
                && actual_descriptor.custody_class() == accepted.custody_class()
        }
    };
    if receipt.commit_mode != SingleUseCommitMode::OutputEmission
        || receipt.commit_mode != expected_commit_mode
        || actual_bytes < MIN_SINGLE_USE_BYTE_LENGTH
        || actual_bytes > max_encoded_bytes
        || actual_descriptor != expected_for_len
        || !wrapper_custody_matches
    {
        return Err(ReceiptFormRefusalProjection {
            expected_slot: slot,
            violated_relation: Some(relation),
            expected_form: Some(DeliveryProofSlotFormDescriptor::SingleUseCustody(
                expected_for_len,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::SingleUseCustody(
                actual_descriptor,
            )),
        });
    }
    Ok(())
}

fn verify_prove_commit_receipts(
    accepted_forms: &DeliveryProofAcceptedForms,
    witness_receipt: SingleUseCommitReceipt,
    wrap_coins_receipt: SingleUseCommitReceipt,
) -> InternalPostDispatchCheckReturn {
    let profile = accepted_forms.slot_profile();
    let Some(witness_slot) = profile.witness_slot else {
        return Err(ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::SingleUseWitness,
            violated_relation: Some(
                DeliveryProofCrossSlotRelation::WitnessCredentialAndOriginAgreement,
            ),
            expected_form: None,
            actual_form: Some(DeliveryProofSlotFormDescriptor::SingleUseCustody(
                witness_receipt.form_descriptor,
            )),
        });
    };
    let witness_len = witness_receipt
        .form_descriptor
        .declared_byte_length()
        .clamp(MIN_SINGLE_USE_BYTE_LENGTH, witness_slot.max_encoded_bytes);
    verify_single_use_commit_receipt(
        DeliveryProofInputSlot::SingleUseWitness,
        DeliveryProofCrossSlotRelation::WitnessCredentialAndOriginAgreement,
        witness_slot.max_encoded_bytes,
        witness_slot.commit_mode,
        witness_slot.expected_single_use_form(witness_len),
        accepted_forms.accepted_witness_single_use_descriptor,
        witness_receipt,
    )?;

    let Some(wrap_slot) = profile.wrap_coins_slot else {
        return Err(ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::SingleUseWrapCoins,
            violated_relation: Some(
                DeliveryProofCrossSlotRelation::WrapCoinsNewEnvelopeConsistency,
            ),
            expected_form: None,
            actual_form: Some(DeliveryProofSlotFormDescriptor::SingleUseCustody(
                wrap_coins_receipt.form_descriptor,
            )),
        });
    };
    let wrap_len = wrap_coins_receipt
        .form_descriptor
        .declared_byte_length()
        .clamp(MIN_SINGLE_USE_BYTE_LENGTH, wrap_slot.max_encoded_bytes);
    verify_single_use_commit_receipt(
        DeliveryProofInputSlot::SingleUseWrapCoins,
        DeliveryProofCrossSlotRelation::WrapCoinsNewEnvelopeConsistency,
        wrap_slot.max_encoded_bytes,
        wrap_slot.commit_mode,
        wrap_slot.expected_single_use_form(wrap_len),
        accepted_forms.accepted_wrap_coins_single_use_descriptor,
        wrap_coins_receipt,
    )
}

const fn interval_descriptor_satisfies(
    expected: IntervalIndexFormDescriptor,
    actual: IntervalIndexFormDescriptor,
) -> bool {
    match (expected, actual) {
        (
            IntervalIndexFormDescriptor::UnconstrainedU64,
            IntervalIndexFormDescriptor::GenesisZero
            | IntervalIndexFormDescriptor::PostGenesisPositive
            | IntervalIndexFormDescriptor::UnconstrainedU64,
        )
        | (IntervalIndexFormDescriptor::GenesisZero, IntervalIndexFormDescriptor::GenesisZero)
        | (
            IntervalIndexFormDescriptor::PostGenesisPositive,
            IntervalIndexFormDescriptor::PostGenesisPositive,
        ) => true,
        (
            IntervalIndexFormDescriptor::GenesisZero,
            IntervalIndexFormDescriptor::PostGenesisPositive
            | IntervalIndexFormDescriptor::UnconstrainedU64,
        )
        | (
            IntervalIndexFormDescriptor::PostGenesisPositive,
            IntervalIndexFormDescriptor::GenesisZero
            | IntervalIndexFormDescriptor::UnconstrainedU64,
        ) => false,
    }
}

fn verify_settlement_binding(
    plan_params: DeliveryProofStagePlanParams,
    accepted_forms: &DeliveryProofAcceptedForms,
    binding: &VerifiedDeliveryBinding,
) -> bool {
    let profile = accepted_forms.slot_profile();
    let has_all_chained = binding.author_envelope_public_key.is_some()
        && binding.previous_envelope_digest.is_some()
        && binding.previous_envelope.is_some();
    let has_any_chained = binding.author_envelope_public_key.is_some()
        || binding.previous_envelope_digest.is_some()
        || binding.previous_envelope.is_some();
    let chaining_matches = if accepted_forms.chains_previous_envelope() {
        has_all_chained
    } else {
        !has_any_chained
    };
    let optional_chained_forms_match = binding
        .author_envelope_public_key
        .as_ref()
        .is_none_or(|pk| pk.form_descriptor() == profile.recipient_public_key_form)
        && binding
            .previous_envelope
            .as_ref()
            .is_none_or(|env| env.form_descriptor() == profile.envelope_form);
    binding.purpose == plan_params.purpose
        && binding.statement_version == accepted_forms.statement_version()
        && binding.verifier_form == plan_params.verifier_form
        && binding.credential_form == plan_params.credential_form
        && binding.identity_scope == accepted_forms.identity_scope()
        && binding.shared_t3_context_digest.is_some()
            == accepted_forms.carries_shared_t3_context_digest()
        && chaining_matches
        && binding.entitlement_contract.form_descriptor() == accepted_forms.principal_form()
        && binding.author_principal.form_descriptor() == accepted_forms.principal_form()
        && binding.recipient_principal.form_descriptor() == accepted_forms.principal_form()
        && binding.source_entitlement.form_descriptor() == accepted_forms.entitlement_form()
        && binding.target_entitlement.form_descriptor() == accepted_forms.entitlement_form()
        && interval_descriptor_satisfies(
            accepted_forms.interval_forms().old_interval_form,
            binding.old_interval.form_descriptor(),
        )
        && interval_descriptor_satisfies(
            accepted_forms.interval_forms().new_interval_form,
            binding.new_interval.form_descriptor(),
        )
        && binding.recipient_envelope_public_key.form_descriptor()
            == profile.recipient_public_key_form
        && binding.new_envelope.form_descriptor() == profile.envelope_form
        && optional_chained_forms_match
}

pub(super) fn verify_operation_output(
    plan_params: DeliveryProofStagePlanParams,
    accepted_forms: &DeliveryProofAcceptedForms,
    output: &DeliveryProofOperationOutput,
) -> InternalPostDispatchCheckReturn {
    if !output.matches_output_form(accepted_forms.output_form()) {
        if output.statement_form() != accepted_forms.statement_form() {
            return Err(ReceiptFormRefusalProjection {
                expected_slot: DeliveryProofInputSlot::DeliveryStatement,
                violated_relation: Some(DeliveryProofCrossSlotRelation::StatementAndProofBinding),
                expected_form: Some(DeliveryProofSlotFormDescriptor::DeliveryStatement(
                    accepted_forms.statement_form(),
                )),
                actual_form: Some(DeliveryProofSlotFormDescriptor::DeliveryStatement(
                    output.statement_form(),
                )),
            });
        }
        if output.proof_form() != accepted_forms.proof_form() {
            return Err(ReceiptFormRefusalProjection {
                expected_slot: DeliveryProofInputSlot::DeliveryProof,
                violated_relation: Some(DeliveryProofCrossSlotRelation::StatementAndProofBinding),
                expected_form: Some(DeliveryProofSlotFormDescriptor::DeliveryProof(
                    accepted_forms.proof_form(),
                )),
                actual_form: Some(DeliveryProofSlotFormDescriptor::DeliveryProof(
                    output.proof_form(),
                )),
            });
        }
        return Err(ReceiptFormRefusalProjection {
            expected_slot: DeliveryProofInputSlot::ParameterSet,
            violated_relation: Some(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
            expected_form: Some(DeliveryProofSlotFormDescriptor::ParameterSet(
                accepted_forms.slot_profile().parameter_set_form,
            )),
            actual_form: None,
        });
    }

    match output {
        DeliveryProofOperationOutput::MintProof(mint_out) => verify_prove_commit_receipts(
            accepted_forms,
            mint_out.witness_commit_receipt,
            mint_out.wrap_coins_commit_receipt,
        ),
        DeliveryProofOperationOutput::TransferProof(transfer_out) => {
            verify_prove_commit_receipts(
                accepted_forms,
                transfer_out.witness_commit_receipt,
                transfer_out.wrap_coins_commit_receipt,
            )?;
            let expected_author_key = accepted_forms
                .slot_profile()
                .author_secret_key_slot
                .map(|slot| slot.secret_key_form);
            if transfer_out.used_author_envelope_secret_key != expected_author_key {
                return Err(ReceiptFormRefusalProjection {
                    expected_slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                    violated_relation: Some(
                        DeliveryProofCrossSlotRelation::AuthorSecretPreviousEnvelopeConsistency,
                    ),
                    expected_form: expected_author_key
                        .map(DeliveryProofSlotFormDescriptor::AuthorEnvelopeSecretKey),
                    actual_form: transfer_out
                        .used_author_envelope_secret_key
                        .map(DeliveryProofSlotFormDescriptor::AuthorEnvelopeSecretKey),
                });
            }
            Ok(())
        }
        DeliveryProofOperationOutput::VerifiedDelivery(verify_out) => {
            if !verify_settlement_binding(plan_params, accepted_forms, &verify_out.binding) {
                return Err(ReceiptFormRefusalProjection {
                    expected_slot: DeliveryProofInputSlot::DeliveryStatement,
                    violated_relation: Some(
                        DeliveryProofCrossSlotRelation::StatementAndProofBinding,
                    ),
                    expected_form: Some(DeliveryProofSlotFormDescriptor::DeliveryStatement(
                        accepted_forms.statement_form(),
                    )),
                    actual_form: Some(DeliveryProofSlotFormDescriptor::DeliveryStatement(
                        verify_out.statement_form,
                    )),
                });
            }
            Ok(())
        }
    }
}
