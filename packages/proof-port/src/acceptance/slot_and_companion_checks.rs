//! Mandatory public-slot, operation-conditioned slot, pairwise-isolation, wrapper-custody, and cross-family companion-form checks for [`super::accept_delivery_proof_forms`].

use boundary_wrappers::secret_wrapper::MIN_SECRET_BYTE_LENGTH;
use boundary_wrappers::single_use_wrapper::MIN_SINGLE_USE_BYTE_LENGTH;

use crate::declaration::{
    DeliveryProofInputFormSet, DeliveryProofInputSlot, DeliveryProofOperationKind,
    DeliveryProofSlotProfile,
};

use super::interface::{
    AcceptedWrapperDescriptors, DeliveryProofAcceptanceParams, DeliveryProofCompanionForms,
    DeliveryProofCompositionRefusal, InternalAcceptanceUnitReturn,
    InternalAcceptedWrapperDescriptorsReturn, InternalSecretDescriptorReturn,
    InternalSingleUseDescriptorReturn,
};

pub(super) fn validate_public_input_forms(
    params: &DeliveryProofAcceptanceParams,
    slot_profile: &DeliveryProofSlotProfile,
    input_forms: &DeliveryProofInputFormSet,
) -> InternalAcceptanceUnitReturn {
    if input_forms.parameter_set_form != slot_profile.parameter_set_form
        || !params
            .declaration
            .admitted_parameter_set_forms()
            .contains(&input_forms.parameter_set_form)
    {
        return Err(DeliveryProofCompositionRefusal::ParameterSetFormMismatch {
            expected_form: slot_profile.parameter_set_form,
            actual_form: input_forms.parameter_set_form,
        });
    }
    if input_forms.statement_form != slot_profile.statement_form
        || !params
            .declaration
            .admitted_statement_forms()
            .contains(&input_forms.statement_form)
    {
        return Err(
            DeliveryProofCompositionRefusal::DeliveryStatementFormMismatch {
                expected_form: slot_profile.statement_form,
                actual_form: input_forms.statement_form,
            },
        );
    }
    if input_forms.principal_form != slot_profile.principal_form
        || !params
            .declaration
            .admitted_principal_forms()
            .contains(&input_forms.principal_form)
    {
        return Err(DeliveryProofCompositionRefusal::PrincipalFormMismatch {
            chain_forms: params.plan_params.chain_forms,
            expected_form: slot_profile.principal_form,
            actual_form: input_forms.principal_form,
        });
    }
    if input_forms.entitlement_form != slot_profile.entitlement_form
        || !params
            .declaration
            .admitted_entitlement_forms()
            .contains(&input_forms.entitlement_form)
    {
        return Err(DeliveryProofCompositionRefusal::EntitlementFormMismatch {
            chain_forms: params.plan_params.chain_forms,
            expected_form: slot_profile.entitlement_form,
            actual_form: input_forms.entitlement_form,
        });
    }
    if input_forms.interval_forms != slot_profile.interval_forms {
        return Err(DeliveryProofCompositionRefusal::IntervalSlotFormsMismatch {
            purpose: params.plan_params.purpose,
            expected_forms: slot_profile.interval_forms,
            actual_forms: input_forms.interval_forms,
        });
    }
    Ok(())
}

fn validate_witness_slot(
    params: &DeliveryProofAcceptanceParams,
    slot_profile: &DeliveryProofSlotProfile,
    input_forms: &DeliveryProofInputFormSet,
) -> InternalSingleUseDescriptorReturn {
    let operation = params.plan_params.operation;
    match slot_profile.witness_slot {
        None => {
            if input_forms.single_use_witness_form.is_some()
                || input_forms.witness_single_use_descriptor.is_some()
            {
                return Err(DeliveryProofCompositionRefusal::UnexpectedInputSlot {
                    operation,
                    slot: DeliveryProofInputSlot::SingleUseWitness,
                });
            }
            Ok(None)
        }
        Some(expectation) => {
            let actual_form = input_forms.single_use_witness_form.ok_or(
                DeliveryProofCompositionRefusal::MissingRequiredInputSlot {
                    operation,
                    slot: DeliveryProofInputSlot::SingleUseWitness,
                },
            )?;
            let admitted_in_declaration = match operation {
                DeliveryProofOperationKind::ProveMint => params
                    .declaration
                    .admitted_mint_witness_forms()
                    .contains(&actual_form),
                DeliveryProofOperationKind::ProveTransfer => params
                    .declaration
                    .admitted_transfer_witness_forms()
                    .contains(&actual_form),
                DeliveryProofOperationKind::Verify => false,
            };
            if actual_form != expectation.witness_form || !admitted_in_declaration {
                return Err(DeliveryProofCompositionRefusal::WitnessFormMismatch {
                    expected_form: expectation.witness_form,
                    actual_form,
                });
            }
            match input_forms.witness_single_use_descriptor {
                None => Ok(None),
                Some(actual_descriptor) => {
                    let actual_bytes = actual_descriptor.declared_byte_length();
                    if actual_bytes < MIN_SINGLE_USE_BYTE_LENGTH
                        || actual_bytes > expectation.max_encoded_bytes
                    {
                        return Err(
                            DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                                slot: DeliveryProofInputSlot::SingleUseWitness,
                                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                                max_bytes: expectation.max_encoded_bytes,
                                actual_bytes,
                            },
                        );
                    }
                    let expected_descriptor = expectation.expected_single_use_form(actual_bytes);
                    if actual_descriptor != expected_descriptor {
                        return Err(
                            DeliveryProofCompositionRefusal::SingleUseWrapperDescriptorMismatch {
                                slot: DeliveryProofInputSlot::SingleUseWitness,
                                expected_descriptor,
                                actual_descriptor,
                            },
                        );
                    }
                    Ok(Some(actual_descriptor))
                }
            }
        }
    }
}

fn validate_wrap_coins_slot(
    params: &DeliveryProofAcceptanceParams,
    slot_profile: &DeliveryProofSlotProfile,
    input_forms: &DeliveryProofInputFormSet,
) -> InternalSingleUseDescriptorReturn {
    let operation = params.plan_params.operation;
    match slot_profile.wrap_coins_slot {
        None => {
            if input_forms.single_use_wrap_coins_form.is_some()
                || input_forms.wrap_coins_single_use_descriptor.is_some()
            {
                return Err(DeliveryProofCompositionRefusal::UnexpectedInputSlot {
                    operation,
                    slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                });
            }
            Ok(None)
        }
        Some(expectation) => {
            let actual_form = input_forms.single_use_wrap_coins_form.ok_or(
                DeliveryProofCompositionRefusal::MissingRequiredInputSlot {
                    operation,
                    slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                },
            )?;
            let actual_algebra = actual_form.envelope_algebra();
            if !actual_algebra.is_recipient_delivery_algebra() {
                return Err(
                    DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
                        slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                        actual_algebra,
                    },
                );
            }
            if actual_form != expectation.wrap_coins_form
                || !params
                    .declaration
                    .admitted_wrap_coins_forms()
                    .contains(&actual_form)
            {
                return Err(DeliveryProofCompositionRefusal::WrapCoinsFormMismatch {
                    expected_form: expectation.wrap_coins_form,
                    actual_form,
                });
            }
            match input_forms.wrap_coins_single_use_descriptor {
                None => Ok(None),
                Some(actual_descriptor) => {
                    let actual_bytes = actual_descriptor.declared_byte_length();
                    if actual_bytes < MIN_SINGLE_USE_BYTE_LENGTH
                        || actual_bytes > expectation.max_encoded_bytes
                    {
                        return Err(
                            DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                                max_bytes: expectation.max_encoded_bytes,
                                actual_bytes,
                            },
                        );
                    }
                    let expected_descriptor = expectation.expected_single_use_form(actual_bytes);
                    if actual_descriptor != expected_descriptor {
                        return Err(
                            DeliveryProofCompositionRefusal::SingleUseWrapperDescriptorMismatch {
                                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                                expected_descriptor,
                                actual_descriptor,
                            },
                        );
                    }
                    Ok(Some(actual_descriptor))
                }
            }
        }
    }
}

fn validate_author_secret_slot(
    params: &DeliveryProofAcceptanceParams,
    slot_profile: &DeliveryProofSlotProfile,
    input_forms: &DeliveryProofInputFormSet,
) -> InternalSecretDescriptorReturn {
    let operation = params.plan_params.operation;
    match slot_profile.author_secret_key_slot {
        None => {
            if input_forms.author_envelope_secret_key_form.is_some()
                || input_forms.author_secret_descriptor.is_some()
            {
                return Err(DeliveryProofCompositionRefusal::UnexpectedInputSlot {
                    operation,
                    slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                });
            }
            Ok(None)
        }
        Some(expectation) => {
            let actual_form = input_forms.author_envelope_secret_key_form.ok_or(
                DeliveryProofCompositionRefusal::MissingRequiredInputSlot {
                    operation,
                    slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                },
            )?;
            let actual_algebra = actual_form.envelope_algebra();
            if !actual_algebra.is_recipient_delivery_algebra() {
                return Err(
                    DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
                        slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                        actual_algebra,
                    },
                );
            }
            if actual_form != expectation.secret_key_form {
                return Err(
                    DeliveryProofCompositionRefusal::AuthorSecretKeyFormMismatch {
                        expected_form: expectation.secret_key_form,
                        actual_form,
                    },
                );
            }
            match input_forms.author_secret_descriptor {
                None => Ok(None),
                Some(actual_descriptor) => {
                    let actual_bytes = actual_descriptor.declared_byte_length();
                    if actual_bytes < MIN_SECRET_BYTE_LENGTH
                        || actual_bytes > expectation.max_encoded_bytes
                    {
                        return Err(
                            DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                                slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                                min_bytes: MIN_SECRET_BYTE_LENGTH,
                                max_bytes: expectation.max_encoded_bytes,
                                actual_bytes,
                            },
                        );
                    }
                    let expected_descriptor = expectation.expected_secret_form(actual_bytes);
                    if actual_descriptor != expected_descriptor {
                        return Err(
                            DeliveryProofCompositionRefusal::AuthorSecretDescriptorMismatch {
                                expected_descriptor,
                                actual_descriptor,
                            },
                        );
                    }
                    Ok(Some(actual_descriptor))
                }
            }
        }
    }
}

fn validate_delivery_proof_slot(
    params: &DeliveryProofAcceptanceParams,
    slot_profile: &DeliveryProofSlotProfile,
    input_forms: &DeliveryProofInputFormSet,
) -> InternalAcceptanceUnitReturn {
    let operation = params.plan_params.operation;
    match slot_profile.delivery_proof_input_form {
        None => {
            if input_forms.delivery_proof_form.is_some() {
                return Err(DeliveryProofCompositionRefusal::UnexpectedInputSlot {
                    operation,
                    slot: DeliveryProofInputSlot::DeliveryProof,
                });
            }
            Ok(())
        }
        Some(expected_form) => {
            let actual_form = input_forms.delivery_proof_form.ok_or(
                DeliveryProofCompositionRefusal::MissingRequiredInputSlot {
                    operation,
                    slot: DeliveryProofInputSlot::DeliveryProof,
                },
            )?;
            if actual_form != expected_form
                || !params
                    .declaration
                    .admitted_proof_forms()
                    .contains(&actual_form)
            {
                return Err(DeliveryProofCompositionRefusal::DeliveryProofFormMismatch {
                    expected_form,
                    actual_form,
                });
            }
            Ok(())
        }
    }
}

pub(super) fn validate_operation_input_slots(
    params: &DeliveryProofAcceptanceParams,
    slot_profile: &DeliveryProofSlotProfile,
    input_forms: &DeliveryProofInputFormSet,
) -> InternalAcceptedWrapperDescriptorsReturn {
    let witness = validate_witness_slot(params, slot_profile, input_forms)?;
    let wrap_coins = validate_wrap_coins_slot(params, slot_profile, input_forms)?;
    let author_secret = validate_author_secret_slot(params, slot_profile, input_forms)?;
    validate_delivery_proof_slot(params, slot_profile, input_forms)?;
    Ok(AcceptedWrapperDescriptors {
        witness,
        wrap_coins,
        author_secret,
    })
}

pub(super) fn validate_companion_forms(
    params: &DeliveryProofAcceptanceParams,
    slot_profile: &DeliveryProofSlotProfile,
    companion: DeliveryProofCompanionForms,
) -> InternalAcceptanceUnitReturn {
    let expected_kem_construction = params.declaration.kem_construction();
    let expected_credential_form = params.plan_params.credential_form;
    let expected_identity_scope = expected_credential_form.identity_scope();
    let expected_capability_choice = params.declaration.capability_choice();
    if companion.kem_construction != expected_kem_construction
        || companion.kem_credential_form != expected_credential_form
        || companion.kem_identity_scope != expected_identity_scope
        || companion.kem_capability_choice != expected_capability_choice
        || !companion
            .kem_construction
            .admits_credential_form(expected_credential_form)
    {
        return Err(DeliveryProofCompositionRefusal::CompanionKemMismatch {
            expected_construction: expected_kem_construction,
            actual_construction: companion.kem_construction,
            expected_credential_form,
            actual_credential_form: companion.kem_credential_form,
            expected_identity_scope,
            actual_identity_scope: companion.kem_identity_scope,
            expected_capability_choice,
            actual_capability_choice: companion.kem_capability_choice,
        });
    }

    for algebra in [
        companion.envelope_algebra,
        companion.recipient_public_key_form.envelope_algebra(),
        companion.envelope_form.envelope_algebra(),
    ] {
        if !algebra.is_recipient_delivery_algebra() {
            return Err(
                DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
                    slot: DeliveryProofInputSlot::DeliveryStatement,
                    actual_algebra: algebra,
                },
            );
        }
    }

    let expected_envelope_construction = params.declaration.envelope_construction();
    let expected_envelope_algebra = params.declaration.envelope_algebra();
    let expected_public_key_form = slot_profile.recipient_public_key_form;
    let expected_envelope_form = slot_profile.envelope_form;
    if companion.envelope_construction != expected_envelope_construction
        || companion.envelope_algebra != expected_envelope_algebra
        || companion.recipient_public_key_form != expected_public_key_form
        || companion.envelope_form != expected_envelope_form
        || !companion
            .envelope_construction
            .admits_envelope_algebra(companion.envelope_algebra)
        || !companion
            .envelope_algebra
            .admits_credential_form(expected_credential_form)
    {
        return Err(DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch {
            expected_construction: expected_envelope_construction,
            actual_construction: companion.envelope_construction,
            expected_algebra: expected_envelope_algebra,
            actual_algebra: companion.envelope_algebra,
            expected_public_key_form,
            actual_public_key_form: companion.recipient_public_key_form,
            expected_envelope_form,
            actual_envelope_form: companion.envelope_form,
        });
    }

    let expected_chain_forms = params.plan_params.chain_forms;
    let expected_principal_form = slot_profile.principal_form;
    let expected_entitlement_form = slot_profile.entitlement_form;
    let expected_statement_version = params.declaration.statement_version();
    let expected_verifier_form = params.plan_params.verifier_form;
    if companion.chain_forms != expected_chain_forms
        || companion.chain_principal_form != expected_principal_form
        || companion.chain_entitlement_form != expected_entitlement_form
        || companion.ledger_statement_version != expected_statement_version
        || companion.ledger_verifier_form != expected_verifier_form
        || !companion
            .chain_forms
            .admits_capability_choice(expected_capability_choice)
    {
        return Err(
            DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch {
                expected_chain_forms,
                actual_chain_forms: companion.chain_forms,
                expected_principal_form,
                actual_principal_form: companion.chain_principal_form,
                expected_entitlement_form,
                actual_entitlement_form: companion.chain_entitlement_form,
                expected_statement_version,
                actual_statement_version: companion.ledger_statement_version,
                expected_verifier_form,
                actual_verifier_form: companion.ledger_verifier_form,
            },
        );
    }

    let expected_compatibility_statement_form = params.declaration.compatibility_statement_form();
    let expected_proof_construction = params.declaration.proof_construction();
    let expected_hash_to_scalar = params.declaration.hash_to_scalar();
    let expected_target_group_encoding = params.declaration.target_group_encoding();
    if companion.compatibility_statement_form != expected_compatibility_statement_form
        || companion.proof_construction != expected_proof_construction
        || companion.hash_to_scalar != expected_hash_to_scalar
        || companion.target_group_encoding != expected_target_group_encoding
        || !companion
            .proof_construction
            .admits_verifier_form(expected_verifier_form)
    {
        return Err(
            DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch {
                expected_statement_form: expected_compatibility_statement_form,
                actual_statement_form: companion.compatibility_statement_form,
                expected_proof_construction,
                actual_proof_construction: companion.proof_construction,
                expected_hash_to_scalar,
                actual_hash_to_scalar: companion.hash_to_scalar,
                expected_target_group_encoding,
                actual_target_group_encoding: companion.target_group_encoding,
            },
        );
    }

    Ok(())
}
