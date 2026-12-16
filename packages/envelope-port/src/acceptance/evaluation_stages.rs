//! Per-operation recipient bearer-delivery and `Q17g` pairwise device-pairing stage evaluators for [`super::accept_envelope`].

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::CredentialProductFormDescriptor;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;

use crate::declaration::{
    EnvelopeCrossSlotRelation, EnvelopeInputSlot, EnvelopeMemberDeclaration, EnvelopeOperation,
    EnvelopeOutputForms, PairwiseGenerateKeysInputForms, PairwiseGenerateKeysOutputForms,
    PairwiseGenerateKeysPlanParams, PairwiseSyncedSecretsFormDescriptor, PairwiseUnwrapInputForms,
    PairwiseUnwrapOutputForms, PairwiseUnwrapPlanParams, PairwiseVerifyPopInputForms,
    PairwiseVerifyPopOutputForms, PairwiseVerifyPopPlanParams, PairwiseWrapInputForms,
    PairwiseWrapOutputForms, PairwiseWrapPlanParams, RecipientGenerateKeysInputForms,
    RecipientGenerateKeysOutputForms, RecipientGenerateKeysPlanParams, RecipientUnwrapInputForms,
    RecipientUnwrapOutputForms, RecipientUnwrapPlanParams, RecipientVerifyPopInputForms,
    RecipientVerifyPopOutputForms, RecipientVerifyPopPlanParams, RecipientWrapInputForms,
    RecipientWrapOutputForms, RecipientWrapPlanParams, VerifiedPopFormDescriptor,
};

use super::evaluation::{
    pairwise_envelope_form, validate_key_generation_seed, validate_pairwise_kem_id,
    validate_pairwise_pq_anchor, validate_pairwise_secrets_payload, validate_pop_statement_form,
    validate_principal_form, validate_public_key_form, validate_recipient_chain_and_signer,
    validate_recipient_credential_algebra, validate_secret_key_form,
    validate_signer_commitment_form, validate_wrap_coins_form, validate_wrap_commit_mode,
    validate_wrapped_envelope_form,
};
use super::interface::{EnvelopeAcceptanceReturn, EnvelopeCompositionRefusal};

pub(super) fn accept_recipient_generate_keys(
    declaration: &EnvelopeMemberDeclaration,
    plan: RecipientGenerateKeysPlanParams,
    input: RecipientGenerateKeysInputForms,
) -> EnvelopeAcceptanceReturn {
    validate_recipient_chain_and_signer(
        declaration,
        EnvelopeOperation::GenerateKeys,
        plan.chain_forms,
        plan.signer_commitment_form,
    )?;
    validate_key_generation_seed(
        declaration,
        EnvelopeOperation::GenerateKeys,
        input.key_generation_seed_form,
    )?;
    match input.compatibility_suite_form {
        CompatibilitySuiteIdFormDescriptor::CanonicalBytes64 => {}
    }
    validate_principal_form(
        declaration,
        EnvelopeOperation::GenerateKeys,
        plan.chain_forms,
        input.recipient_principal_form,
    )?;
    validate_signer_commitment_form(
        declaration,
        EnvelopeOperation::GenerateKeys,
        plan.signer_commitment_form,
        input.signer_key_commitment_form,
    )?;
    Ok(EnvelopeOutputForms::RecipientGenerateKeys(
        RecipientGenerateKeysOutputForms {
            public_key_form: declaration.public_key_form(),
            secret_key_form: declaration.secret_key_form(),
            pop_statement_form: declaration.pop_statement_form(),
        },
    ))
}

pub(super) fn accept_recipient_verify_pop(
    declaration: &EnvelopeMemberDeclaration,
    plan: RecipientVerifyPopPlanParams,
    input: RecipientVerifyPopInputForms,
) -> EnvelopeAcceptanceReturn {
    validate_recipient_chain_and_signer(
        declaration,
        EnvelopeOperation::VerifyPop,
        plan.chain_forms,
        plan.signer_commitment_form,
    )?;
    validate_public_key_form(
        declaration,
        EnvelopeOperation::VerifyPop,
        input.recipient_public_key_form,
    )?;
    validate_pop_statement_form(
        declaration,
        EnvelopeOperation::VerifyPop,
        input.pop_statement_form,
    )?;
    match input.compatibility_suite_form {
        CompatibilitySuiteIdFormDescriptor::CanonicalBytes64 => {}
    }
    validate_principal_form(
        declaration,
        EnvelopeOperation::VerifyPop,
        plan.chain_forms,
        input.recipient_principal_form,
    )?;
    validate_signer_commitment_form(
        declaration,
        EnvelopeOperation::VerifyPop,
        plan.signer_commitment_form,
        input.signer_key_commitment_form,
    )?;
    Ok(EnvelopeOutputForms::RecipientVerifyPop(
        RecipientVerifyPopOutputForms {
            verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration {
                algebra: declaration.envelope_algebra(),
                principal_form: input.recipient_principal_form,
                signer_commitment_form: input.signer_key_commitment_form,
            },
        },
    ))
}

pub(super) fn accept_recipient_wrap(
    declaration: &EnvelopeMemberDeclaration,
    plan: RecipientWrapPlanParams,
    input: RecipientWrapInputForms,
) -> EnvelopeAcceptanceReturn {
    validate_recipient_credential_algebra(
        declaration,
        EnvelopeOperation::Wrap,
        plan.credential_form,
    )?;
    let wrap_coins_scope = plan.credential_form.identity_scope().to_single_use_scope();
    validate_wrap_commit_mode(
        declaration,
        EnvelopeOperation::Wrap,
        wrap_coins_scope,
        plan.commit_mode,
    )?;
    validate_public_key_form(
        declaration,
        EnvelopeOperation::Wrap,
        input.recipient_public_key_form,
    )?;
    match input.parameter_set_digest_form {
        ParameterSetDigestFormDescriptor::CanonicalBytes64 => {}
    }
    let expected_credential_form =
        CredentialProductFormDescriptor::from_credential_form(plan.credential_form);
    if input.credential_payload_form != expected_credential_form {
        return Err(
            EnvelopeCompositionRefusal::CredentialPayloadFormDisagreement {
                member: declaration.identifier(),
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::CredentialPayload,
                relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
                expected_form: expected_credential_form,
                actual_form: input.credential_payload_form,
            },
        );
    }
    let expected_envelope_form =
        EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form);
    validate_wrap_coins_form(
        declaration,
        EnvelopeOperation::Wrap,
        expected_envelope_form,
        input.wrap_coins_form,
    )?;
    Ok(EnvelopeOutputForms::RecipientWrap(
        RecipientWrapOutputForms {
            envelope_form: expected_envelope_form,
            wrap_coins_commit_scope: input.wrap_coins_form.single_use_scope(),
        },
    ))
}

pub(super) fn accept_recipient_unwrap(
    declaration: &EnvelopeMemberDeclaration,
    plan: RecipientUnwrapPlanParams,
    input: RecipientUnwrapInputForms,
) -> EnvelopeAcceptanceReturn {
    validate_recipient_credential_algebra(
        declaration,
        EnvelopeOperation::Unwrap,
        plan.credential_form,
    )?;
    validate_secret_key_form(
        declaration,
        EnvelopeOperation::Unwrap,
        input.recipient_secret_key_form,
    )?;
    validate_public_key_form(
        declaration,
        EnvelopeOperation::Unwrap,
        input.recipient_public_key_form,
    )?;
    match input.parameter_set_digest_form {
        ParameterSetDigestFormDescriptor::CanonicalBytes64 => {}
    }
    let expected_envelope_form =
        EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form);
    validate_wrapped_envelope_form(
        declaration,
        EnvelopeOperation::Unwrap,
        expected_envelope_form,
        input.wrapped_envelope_form,
    )?;
    Ok(EnvelopeOutputForms::RecipientUnwrap(
        RecipientUnwrapOutputForms {
            credential_form: CredentialProductFormDescriptor::from_credential_form(
                plan.credential_form,
            ),
        },
    ))
}

pub(super) fn accept_pairwise_generate_keys(
    declaration: &EnvelopeMemberDeclaration,
    plan: PairwiseGenerateKeysPlanParams,
    input: PairwiseGenerateKeysInputForms,
) -> EnvelopeAcceptanceReturn {
    validate_pairwise_kem_id(
        declaration,
        EnvelopeOperation::GenerateKeys,
        plan.hpke_kem_id,
    )?;
    validate_key_generation_seed(
        declaration,
        EnvelopeOperation::GenerateKeys,
        input.key_generation_seed_form,
    )?;
    validate_pairwise_pq_anchor(
        declaration,
        EnvelopeOperation::GenerateKeys,
        EnvelopeInputSlot::ReaderPqAnchor,
        input.reader_pq_anchor_form,
    )?;
    Ok(EnvelopeOutputForms::PairwiseGenerateKeys(
        PairwiseGenerateKeysOutputForms {
            public_key_form: declaration.public_key_form(),
            secret_key_form: declaration.secret_key_form(),
        },
    ))
}

pub(super) fn accept_pairwise_verify_pop(
    declaration: &EnvelopeMemberDeclaration,
    plan: PairwiseVerifyPopPlanParams,
    input: PairwiseVerifyPopInputForms,
) -> EnvelopeAcceptanceReturn {
    validate_pairwise_kem_id(declaration, EnvelopeOperation::VerifyPop, plan.hpke_kem_id)?;
    validate_public_key_form(
        declaration,
        EnvelopeOperation::VerifyPop,
        input.recipient_public_key_form,
    )?;
    validate_pop_statement_form(
        declaration,
        EnvelopeOperation::VerifyPop,
        input.pop_statement_form,
    )?;
    validate_pairwise_pq_anchor(
        declaration,
        EnvelopeOperation::VerifyPop,
        EnvelopeInputSlot::ReaderPqAnchor,
        input.reader_pq_anchor_form,
    )?;
    Ok(EnvelopeOutputForms::PairwiseVerifyPop(
        PairwiseVerifyPopOutputForms {
            verified_pop_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                hpke_kem_id: plan.hpke_kem_id,
                reader_anchor_form: input.reader_pq_anchor_form,
            },
        },
    ))
}

pub(super) fn accept_pairwise_wrap(
    declaration: &EnvelopeMemberDeclaration,
    plan: PairwiseWrapPlanParams,
    input: PairwiseWrapInputForms,
) -> EnvelopeAcceptanceReturn {
    validate_pairwise_kem_id(declaration, EnvelopeOperation::Wrap, plan.hpke_kem_id)?;
    validate_wrap_commit_mode(
        declaration,
        EnvelopeOperation::Wrap,
        SingleUseScope::Unscoped,
        plan.commit_mode,
    )?;
    validate_public_key_form(
        declaration,
        EnvelopeOperation::Wrap,
        input.recipient_public_key_form,
    )?;
    validate_pairwise_pq_anchor(
        declaration,
        EnvelopeOperation::Wrap,
        EnvelopeInputSlot::RootPqAnchor,
        input.root_pq_anchor_form,
    )?;
    validate_pairwise_pq_anchor(
        declaration,
        EnvelopeOperation::Wrap,
        EnvelopeInputSlot::ReaderPqAnchor,
        input.reader_pq_anchor_form,
    )?;
    validate_pairwise_secrets_payload(
        declaration,
        EnvelopeOperation::Wrap,
        input.pairwise_secrets_form,
    )?;
    let expected_envelope_form = pairwise_envelope_form(plan.hpke_kem_id);
    validate_wrap_coins_form(
        declaration,
        EnvelopeOperation::Wrap,
        expected_envelope_form,
        input.wrap_coins_form,
    )?;
    Ok(EnvelopeOutputForms::PairwiseWrap(PairwiseWrapOutputForms {
        envelope_form: expected_envelope_form,
        wrap_coins_commit_scope: input.wrap_coins_form.single_use_scope(),
    }))
}

pub(super) fn accept_pairwise_unwrap(
    declaration: &EnvelopeMemberDeclaration,
    plan: PairwiseUnwrapPlanParams,
    input: PairwiseUnwrapInputForms,
) -> EnvelopeAcceptanceReturn {
    validate_pairwise_kem_id(declaration, EnvelopeOperation::Unwrap, plan.hpke_kem_id)?;
    validate_secret_key_form(
        declaration,
        EnvelopeOperation::Unwrap,
        input.recipient_secret_key_form,
    )?;
    validate_public_key_form(
        declaration,
        EnvelopeOperation::Unwrap,
        input.recipient_public_key_form,
    )?;
    validate_pairwise_pq_anchor(
        declaration,
        EnvelopeOperation::Unwrap,
        EnvelopeInputSlot::RootPqAnchor,
        input.root_pq_anchor_form,
    )?;
    validate_pairwise_pq_anchor(
        declaration,
        EnvelopeOperation::Unwrap,
        EnvelopeInputSlot::ReaderPqAnchor,
        input.reader_pq_anchor_form,
    )?;
    let expected_envelope_form = pairwise_envelope_form(plan.hpke_kem_id);
    validate_wrapped_envelope_form(
        declaration,
        EnvelopeOperation::Unwrap,
        expected_envelope_form,
        input.wrapped_envelope_form,
    )?;
    Ok(EnvelopeOutputForms::PairwiseUnwrap(
        PairwiseUnwrapOutputForms {
            synced_secrets_form: PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle,
        },
    ))
}
