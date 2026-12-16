//! Unit tests for pre-effect move-only `WrapCoinsProduct` recovery and opaque member-error downcasting through [`EnvelopeError`] on `dyn IEnvelopePort::wrap` refusals.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseScope,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor,
    build_credential_product,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};

use crate::declaration::{
    EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    PairwiseWrapPlanParamsOverrides, build_pairwise_wrap_plan_params,
};
use crate::error::{
    EnvelopeCauseKind, EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause,
    EnvelopeErrorConstructorParams, EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail,
    EnvelopeRefusalKind, EnvelopeSlotFormDescriptor, EnvelopeUnconsumedSingleUseInputs,
    SampleEnvelopeMemberError, SampleEnvelopeMemberErrorOverrides,
    build_sample_envelope_member_error,
};

use super::test_dispatch_and_recovery::{
    DeterministicTestEnvelopePort, assert_send_future_and_poll_two_step,
};
use super::{
    EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapParamsOverrides,
    EnvelopeWrapPayloadOverrides, EnvelopeWrapPlanParams, IEnvelopePort,
    PairwiseWrapInputOverrides, RecipientWrapInputOverrides, build_envelope_wrap_params,
    build_envelope_wrap_payload, build_pairwise_wrap_input, build_recipient_wrap_input,
};

/// Covers: CR-04, IW-05
/// Contract: pre-effect IEnvelopePort::wrap refusals (cross-category recipient DisallowedCredentialForm, pairwise HolderSeed SlotFormMismatch, pre-commit opaque concrete MemberSource, and ResumeByKey) return whole typed EnvelopeError values preserving unconsumed move-only WrapCoinsProduct by move and allowing reference downcasting of opaque member errors.
/// Arrange: recipient C12MpCat5AssetMlwe WrapCoinsProduct and cross-category C12MpCat3Asset CredentialProduct, pairwise MlKem1024PairwiseSecretSync WrapCoinsProduct with HolderSeed payload and with a pre-commit failing DeterministicTestEnvelopePort, plus an EnvelopeWrapInvocation::ResumeByKey payload.
/// Act: invoke wrap across all four refusal paths through &dyn IEnvelopePort, extract unconsumed WrapCoinsProduct values by move, and commit each recovered WrapCoinsProduct under OutputEmission.
/// Assert: all four refusals equal their expected whole outer EnvelopeError values; all three fresh pre-effect refusals preserve exact WrapCoinsProduct content and commit cleanly under OutputEmission with AssetScope (recipient) and Unscoped (pairwise) receipts; MemberSource reports EnvelopeCauseKind::MemberSource and downcasts by reference to SampleEnvelopeMemberError; and ResumeByKey reports EnvelopeRefusalKind::ReceiptFormRefusal with zero unconsumed single-use inputs.
#[test]
fn wrap_pre_effect_refusals_preserve_move_only_wrap_coins_and_downcast_opaque_member_sources() {
    // Arrange
    let recipient_port = DeterministicTestEnvelopePort::new(EnvelopeIdentifier::MlweCat5);
    let dyn_recipient: &dyn IEnvelopePort = &recipient_port;
    let pairwise_port = DeterministicTestEnvelopePort::new(EnvelopeIdentifier::MlKem1024);
    let dyn_pairwise: &dyn IEnvelopePort = &pairwise_port;
    let failing_pairwise_port =
        DeterministicTestEnvelopePort::with_pre_commit_wrap_failure(EnvelopeIdentifier::MlKem1024);
    let dyn_failing_pairwise: &dyn IEnvelopePort = &failing_pairwise_port;

    let cross_cat_cred = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat3Asset),
        view: None,
    });
    let holder_seed_bundle_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    };
    let holder_seed_bundle = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(holder_seed_bundle_form),
        secret_bytes: None,
    });
    let pairwise_wrap_params = build_envelope_wrap_params(EnvelopeWrapParamsOverrides {
        plan_params: Some(EnvelopeWrapPlanParams::PairwiseDevicePairing(
            build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides::default()),
        )),
    });

    let expected_cross_cat_err = EnvelopeError::try_new(EnvelopeErrorConstructorParams {
        disposition: EnvelopeDisposition::ValueRefusal,
        cause: EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReceiptFormRefusal {
            reason: EnvelopeReceiptRefusalReason::DisallowedCredentialForm {
                member: EnvelopeIdentifier::MlweCat5,
                credential_form: CredentialForm::C12MpCat3Asset,
            },
        }),
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            }),
        ),
    })
    .expect("valid expected cross-category error");
    let expected_holder_seed_err = EnvelopeError::try_new(EnvelopeErrorConstructorParams {
        disposition: EnvelopeDisposition::ValueRefusal,
        cause: EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReceiptFormRefusal {
            reason: EnvelopeReceiptRefusalReason::SlotFormMismatch {
                expected_slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                received_form: EnvelopeSlotFormDescriptor::Secret(holder_seed_bundle_form),
                violated_relation: None,
            },
        }),
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            }),
        ),
    })
    .expect("valid expected HolderSeed wrap error");
    let expected_member_source =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlKem1024),
            operation: Some(EnvelopeOperation::Wrap),
        });
    let expected_member_wrap_err = EnvelopeError::try_new(EnvelopeErrorConstructorParams {
        disposition: EnvelopeDisposition::ValueRefusal,
        cause: EnvelopeErrorCause::from_member_error(expected_member_source.clone()),
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            }),
        ),
    })
    .expect("valid expected member wrap error");
    let expected_resume_err = EnvelopeError::try_new(EnvelopeErrorConstructorParams {
        disposition: EnvelopeDisposition::ValueRefusal,
        cause: EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReceiptFormRefusal {
            reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                operation: EnvelopeOperation::Wrap,
            },
        }),
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
    })
    .expect("valid expected ResumeByKey wrap error");

    // Act
    let cross_cat_err = assert_send_future_and_poll_two_step(dyn_recipient.wrap(
        build_envelope_wrap_params(EnvelopeWrapParamsOverrides::default()),
        build_envelope_wrap_payload(EnvelopeWrapPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(build_recipient_wrap_input(
                    RecipientWrapInputOverrides {
                        credential_payload: Some(cross_cat_cred),
                        ..RecipientWrapInputOverrides::default()
                    },
                )),
            ))),
        }),
    ))
    .expect_err("cross-category credential wrap must refuse pre-commit");

    let holder_seed_err = assert_send_future_and_poll_two_step(dyn_pairwise.wrap(
        pairwise_wrap_params,
        build_envelope_wrap_payload(EnvelopeWrapPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::PairwiseDevicePairing(build_pairwise_wrap_input(
                    PairwiseWrapInputOverrides {
                        pairwise_secrets_payload: Some(holder_seed_bundle),
                        ..PairwiseWrapInputOverrides::default()
                    },
                )),
            ))),
        }),
    ))
    .expect_err("HolderSeed pairwise wrap must refuse pre-commit");

    let member_wrap_err = assert_send_future_and_poll_two_step(dyn_failing_pairwise.wrap(
        pairwise_wrap_params,
        build_envelope_wrap_payload(EnvelopeWrapPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::PairwiseDevicePairing(build_pairwise_wrap_input(
                    PairwiseWrapInputOverrides::default(),
                )),
            ))),
        }),
    ))
    .expect_err("injected pre-commit member error must preserve wrap_coins");

    let resume_err = assert_send_future_and_poll_two_step(dyn_recipient.wrap(
        build_envelope_wrap_params(EnvelopeWrapParamsOverrides::default()),
        build_envelope_wrap_payload(EnvelopeWrapPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeWrapInvocation::ResumeByKey),
        }),
    ))
    .expect_err("ResumeByKey on stateless wrap must refuse pre-effect");

    // Assert
    assert_eq!(cross_cat_err, expected_cross_cat_err);
    let recovered_mlwe_coins = cross_cat_err
        .into_unconsumed_wrap_coins()
        .expect("expected unconsumed recipient WrapCoinsProduct");
    assert_eq!(
        recovered_mlwe_coins,
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
            view: None,
        })
    );
    assert_eq!(
        recovered_mlwe_coins
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("recovered recipient coins commit cleanly")
            .form_descriptor
            .scope(),
        SingleUseScope::AssetScope
    );

    assert_eq!(holder_seed_err, expected_holder_seed_err);
    let recovered_holder_coins = holder_seed_err
        .into_unconsumed_wrap_coins()
        .expect("expected unconsumed pairwise WrapCoinsProduct");
    assert_eq!(
        recovered_holder_coins,
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: None,
        })
    );
    assert_eq!(
        recovered_holder_coins
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("recovered HolderSeed-refused pairwise coins commit cleanly")
            .form_descriptor
            .scope(),
        SingleUseScope::Unscoped
    );

    assert_eq!(member_wrap_err, expected_member_wrap_err);
    assert_eq!(
        member_wrap_err.cause_kind(),
        EnvelopeCauseKind::MemberSource
    );
    assert_eq!(
        member_wrap_err.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_member_source)
    );
    let recovered_member_coins = member_wrap_err
        .into_unconsumed_wrap_coins()
        .expect("expected unconsumed pairwise WrapCoinsProduct on member failure");
    assert_eq!(
        recovered_member_coins,
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: None,
        })
    );
    assert_eq!(
        recovered_member_coins
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("recovered pairwise coins commit cleanly")
            .form_descriptor
            .scope(),
        SingleUseScope::Unscoped
    );

    assert_eq!(resume_err, expected_resume_err);
    assert_eq!(
        resume_err.refusal_kind(),
        Some(EnvelopeRefusalKind::ReceiptFormRefusal)
    );
    assert!(!resume_err.has_unconsumed_single_use_inputs());
} // wrap_pre_effect_refusals_preserve_move_only_wrap_coins_and_downcast_opaque_member_sources
