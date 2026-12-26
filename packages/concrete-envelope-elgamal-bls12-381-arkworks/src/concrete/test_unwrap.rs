//! Unit tests covering `IEnvelopePort::unwrap` success, `MemoryOnly` custody gating, `ResumeByKey`, unaccepted forms, and malformed input receipts for [`super::ElgamalBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use envelope_port::declaration::{
    EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation, RecipientUnwrapPlanParams,
    RecipientWrapPlanParams,
};
use envelope_port::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs,
};
use envelope_port::port::{
    EnvelopeUnwrapInput, EnvelopeUnwrapInvocation, EnvelopeUnwrapOutput, EnvelopeUnwrapParams,
    EnvelopeUnwrapPayload, EnvelopeUnwrapPlanParams, EnvelopeWrapInput, EnvelopeWrapInvocation,
    EnvelopeWrapOutput, EnvelopeWrapParams, EnvelopeWrapPayload, EnvelopeWrapPlanParams,
    IEnvelopePort, RecipientGenerateKeysOutput, RecipientUnwrapInput, RecipientWrapInput,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialFormsError, CredentialProduct,
};
use protocol_products::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    arb_malformed_parameter_set_digest, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    arb_malformed_envelope_public_key_product, arb_malformed_envelope_secret_key_product,
};

use crate::error::ElgamalBls12_381RefusalDetail;

use super::test_harness::{
    assert_member_concrete_refusal, draw_seeded_sample, generate_keypair_bundle,
    make_bls12_381_wrap_coins, make_valid_bls12_381_credential, poll_future_bounded,
    wire_healthy_entropy_deps, wire_real_hashing_deps,
};
use super::{
    ElgamalBls12_381ArkworksConcrete, ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};

fn wrap_for_test(
    concrete: &ElgamalBls12_381ArkworksConcrete,
    keypair: &RecipientGenerateKeysOutput,
    credential_form: CredentialForm,
    digest: &ParameterSetDigest,
    cred: &CredentialProduct,
    rho_last: u8,
    sigma_last: u8,
) -> EnvelopeProduct {
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let wrapped = poll_future_bounded(concrete.wrap(
        EnvelopeWrapParams {
            plan_params: EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
                credential_form,
                commit_mode: SingleUseCommitMode::OutputEmission,
            }),
        },
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: keypair.generated_public_key.clone(),
                    parameter_set_digest: digest.clone(),
                    credential_payload: cred.clone(),
                    wrap_coins: make_bls12_381_wrap_coins(
                        credential_form,
                        digest.clone(),
                        rho_last,
                        sigma_last,
                    ),
                }),
            )),
        },
    ))
    .expect("wrap succeeds");
    let EnvelopeWrapOutput::RecipientDelivery(out) = wrapped else {
        panic!("expected RecipientDelivery");
    };
    out.wrapped_envelope
}

// Covers: CR-04@v2, CR-07@v2, E93@v2, BRANCH-UNWRAP-SUCCESS@v2, BRANCH-UNWRAP-REFUSE-RESUME-BY-KEY@v2, BRANCH-UNWRAP-REFUSE-UNACCEPTED-FORM@v2
// Contract: unwrap round-trips wrapped Asset and Entitlement credentials into exact MemoryOnly CredentialProduct outputs refusing expose_for_custody without calling entropy-port, refuses ResumeByKey, and refuses unaccepted credential-form plans.
// Arrange: healthy concrete with generated keypair, wrapped Asset and Entitlement envelopes, ResumeByKey, and disallowed C12MpCat5Asset plan.
// Act: invoke unwrap on valid Asset and Entitlement envelopes, ResumeByKey, and C12MpCat5Asset plan.
// Assert: both valid unwraps recover exact original credentials refusing at-rest custody with zero entropy draws, and both negative cases equal exact ReceiptFormRefusal EnvelopeErrors.
#[test]
fn unwrap_round_trips_memory_only_credentials_and_refuses_resume_and_unaccepted_forms() {
    // Arrange
    let (entropy_deps, entropy_sub) = wire_healthy_entropy_deps(401);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let keypair = generate_keypair_bundle(&concrete, 0x71, 0x11);
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let asset_cred = make_valid_bls12_381_credential(
        CredentialForm::BonehBoyenBls12_381Asset,
        digest.clone(),
        3,
        5,
    );
    let ent_cred = make_valid_bls12_381_credential(
        CredentialForm::BonehBoyenBls12_381Entitlement,
        digest.clone(),
        7,
        11,
    );
    let asset_env = wrap_for_test(
        &concrete,
        &keypair,
        CredentialForm::BonehBoyenBls12_381Asset,
        &digest,
        &asset_cred,
        13,
        17,
    );
    let ent_env = wrap_for_test(
        &concrete,
        &keypair,
        CredentialForm::BonehBoyenBls12_381Entitlement,
        &digest,
        &ent_cred,
        19,
        23,
    );
    let draws_before = entropy_sub.snapshot().expect("snapshot").emitted_draw_count;
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let unwrapped_asset = poll_future_bounded(concrete.unwrap(
        EnvelopeUnwrapParams {
            plan_params: EnvelopeUnwrapPlanParams::RecipientDelivery(RecipientUnwrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            }),
        },
        EnvelopeUnwrapPayload {
            idempotency_key: key,
            invocation: EnvelopeUnwrapInvocation::Fresh(EnvelopeUnwrapInput::RecipientDelivery(
                RecipientUnwrapInput {
                    recipient_secret_key: keypair.generated_secret_key.clone(),
                    recipient_public_key: keypair.generated_public_key.clone(),
                    parameter_set_digest: digest.clone(),
                    wrapped_envelope: asset_env.clone(),
                },
            )),
        },
    ))
    .expect("Asset unwrap succeeds");
    let unwrapped_ent = poll_future_bounded(concrete.unwrap(
        EnvelopeUnwrapParams {
            plan_params: EnvelopeUnwrapPlanParams::RecipientDelivery(RecipientUnwrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
            }),
        },
        EnvelopeUnwrapPayload {
            idempotency_key: key,
            invocation: EnvelopeUnwrapInvocation::Fresh(EnvelopeUnwrapInput::RecipientDelivery(
                RecipientUnwrapInput {
                    recipient_secret_key: keypair.generated_secret_key.clone(),
                    recipient_public_key: keypair.generated_public_key.clone(),
                    parameter_set_digest: digest.clone(),
                    wrapped_envelope: ent_env,
                },
            )),
        },
    ))
    .expect("Entitlement unwrap succeeds");
    let draws_after = entropy_sub.snapshot().expect("snapshot").emitted_draw_count;
    let resume_err = poll_future_bounded(concrete.unwrap(
        EnvelopeUnwrapParams {
            plan_params: EnvelopeUnwrapPlanParams::RecipientDelivery(RecipientUnwrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            }),
        },
        EnvelopeUnwrapPayload {
            idempotency_key: key,
            invocation: EnvelopeUnwrapInvocation::ResumeByKey,
        },
    ))
    .expect_err("ResumeByKey must fail");
    let unaccepted_err = poll_future_bounded(concrete.unwrap(
        EnvelopeUnwrapParams {
            plan_params: EnvelopeUnwrapPlanParams::RecipientDelivery(RecipientUnwrapPlanParams {
                credential_form: CredentialForm::C12MpCat5Asset,
            }),
        },
        EnvelopeUnwrapPayload {
            idempotency_key: key,
            invocation: EnvelopeUnwrapInvocation::Fresh(EnvelopeUnwrapInput::RecipientDelivery(
                RecipientUnwrapInput {
                    recipient_secret_key: keypair.generated_secret_key,
                    recipient_public_key: keypair.generated_public_key,
                    parameter_set_digest: digest,
                    wrapped_envelope: asset_env,
                },
            )),
        },
    ))
    .expect_err("C12MpCat5Asset must be refused");

    // Assert
    assert_eq!(draws_before, draws_after);
    let EnvelopeUnwrapOutput::RecipientDelivery(asset_out) = unwrapped_asset else {
        panic!("expected RecipientDelivery");
    };
    let EnvelopeUnwrapOutput::RecipientDelivery(ent_out) = unwrapped_ent else {
        panic!("expected RecipientDelivery");
    };
    assert_eq!(asset_out.decrypted_credential, asset_cred);
    assert_eq!(ent_out.decrypted_credential, ent_cred);
    assert_eq!(
        asset_out.decrypted_credential.expose_for_custody(),
        Err(CredentialFormsError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            }
        ))
    );
    assert_eq!(
        resume_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Unwrap,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        unaccepted_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::DisallowedCredentialForm {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    credential_form: CredentialForm::C12MpCat5Asset,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
} // unwrap_round_trips_memory_only_credentials_and_refuses_resume_and_unaccepted_forms

// Covers: CR-04@v2, CR-07@v2, BRANCH-UNWRAP-REFUSE-INPUT-RECEIPT@v2
// Contract: unwrap refuses malformed parameter_set_digest, recipient_public_key, and recipient_secret_key receipts with whole outer EnvelopeError and downcast ElgamalBls12_381ArkworksError InputReceiptDecode { slot } equality.
// Arrange: healthy concrete with wrapped Asset envelope and seeded malformed receipts for each slot.
// Act: invoke unwrap on each malformed input slot.
// Assert: every failure matches whole outer EnvelopeError and downcast InputReceiptDecode { slot } equality.
#[test]
fn unwrap_refuses_malformed_input_receipts() {
    // Arrange
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(404);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let keypair = generate_keypair_bundle(&concrete, 0x74, 0x22);
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let cred = make_valid_bls12_381_credential(
        CredentialForm::BonehBoyenBls12_381Asset,
        digest.clone(),
        3,
        5,
    );
    let env = wrap_for_test(
        &concrete,
        &keypair,
        CredentialForm::BonehBoyenBls12_381Asset,
        &digest,
        &cred,
        13,
        17,
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = EnvelopeUnwrapParams {
        plan_params: EnvelopeUnwrapPlanParams::RecipientDelivery(RecipientUnwrapPlanParams {
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        }),
    };
    let malformed_cases = [
        (
            EnvelopeInputSlot::ParameterSetDigest,
            RecipientUnwrapInput {
                recipient_secret_key: keypair.generated_secret_key.clone(),
                recipient_public_key: keypair.generated_public_key.clone(),
                parameter_set_digest: draw_seeded_sample(
                    arb_malformed_parameter_set_digest(digest.form_descriptor()),
                    0x41,
                ),
                wrapped_envelope: env.clone(),
            },
        ),
        (
            EnvelopeInputSlot::RecipientPublicKey,
            RecipientUnwrapInput {
                recipient_secret_key: keypair.generated_secret_key.clone(),
                recipient_public_key: draw_seeded_sample(
                    arb_malformed_envelope_public_key_product(
                        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    0x42,
                ),
                parameter_set_digest: digest.clone(),
                wrapped_envelope: env.clone(),
            },
        ),
        (
            EnvelopeInputSlot::RecipientSecretKey,
            RecipientUnwrapInput {
                recipient_secret_key: draw_seeded_sample(
                    arb_malformed_envelope_secret_key_product(
                        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    0x43,
                ),
                recipient_public_key: keypair.generated_public_key,
                parameter_set_digest: digest,
                wrapped_envelope: env,
            },
        ),
    ];

    // Act
    let results: Vec<(EnvelopeInputSlot, EnvelopeError)> = malformed_cases
        .into_iter()
        .map(|(slot, input)| {
            let err = poll_future_bounded(concrete.unwrap(
                params,
                EnvelopeUnwrapPayload {
                    idempotency_key: key,
                    invocation: EnvelopeUnwrapInvocation::Fresh(
                        EnvelopeUnwrapInput::RecipientDelivery(input),
                    ),
                },
            ))
            .expect_err("malformed unwrap receipt must fail");
            (slot, err)
        })
        .collect();

    // Assert
    for (slot, err) in results {
        assert_member_concrete_refusal(
            &err,
            EnvelopeOperation::Unwrap,
            ElgamalBls12_381RefusalDetail::InputReceiptDecode { slot },
            None,
        );
    }
} // unwrap_refuses_malformed_input_receipts
