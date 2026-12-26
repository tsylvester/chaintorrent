//! Unit tests covering `IEnvelopePort::wrap` success, `ResumeByKey`, unaccepted forms, and malformed/mismatched input-receipt refusals with single-use `WrapCoinsProduct` move recovery for [`super::ElgamalBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use envelope_port::declaration::{
    EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation, RecipientWrapPlanParams,
};
use envelope_port::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs,
};
use envelope_port::port::{
    EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapOutput, EnvelopeWrapParams,
    EnvelopeWrapPayload, EnvelopeWrapPlanParams, IEnvelopePort, RecipientWrapInput,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, arb_malformed_parameter_set_digest,
    build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};

use crate::error::ElgamalBls12_381RefusalDetail;

use super::test_harness::{
    assert_member_concrete_refusal, assert_recovers_committable_coins, draw_seeded_sample,
    generate_keypair_bundle, make_bls12_381_wrap_coins, make_valid_bls12_381_credential,
    poll_future_bounded, wire_healthy_entropy_deps, wire_real_hashing_deps,
};
use super::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};

// Covers: CR-04@v2, CR-07@v2, E93@v2, BRANCH-WRAP-SUCCESS-COMMIT-COINS@v2, BRANCH-WRAP-REFUSE-RESUME-BY-KEY@v2, BRANCH-WRAP-REFUSE-UNACCEPTED-FORM-RECOVER-COINS@v2
// Contract: wrap emits BLS12-381 Asset and Entitlement envelopes and commits single-use wrap coins under OutputEmission and Asset HolderAssistedGrantEmission without calling entropy-port, refuses ResumeByKey, and refuses disallowed commit modes (Entitlement HolderAssistedGrantEmission) while returning unconsumed WrapCoinsProduct by move.
// Arrange: healthy concrete with generated recipient public key, valid Asset and Entitlement credentials, single-use wrap coins, ResumeByKey, and disallowed Entitlement HolderAssistedGrantEmission plan.
// Act: invoke wrap across Asset(OutputEmission), Asset(HolderAssistedGrantEmission), Entitlement(OutputEmission), ResumeByKey, and Entitlement(HolderAssistedGrantEmission).
// Assert: all three valid wraps emit matching EnvelopeProductFormDescriptor and SingleUseCommitReceipt with zero additional entropy draws, ResumeByKey matches UnsupportedKeyOnlyResume, and Entitlement HolderAssistedGrantEmission equals DisallowedWrapCommitMode while recovering committable Entitlement wrap coins.
#[test]
fn wrap_succeeds_commits_coins_and_refuses_resume_and_unaccepted_forms_recovering_coins() {
    // Arrange
    let (entropy_deps, entropy_sub) = wire_healthy_entropy_deps(301);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let pk = generate_keypair_bundle(&concrete, 0x61, 0x11).generated_public_key;
    let draws_before = entropy_sub.snapshot().expect("snapshot").emitted_draw_count;
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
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

    // Act
    let out_asset_emit = poll_future_bounded(concrete.wrap(
        EnvelopeWrapParams {
            plan_params: EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                commit_mode: SingleUseCommitMode::OutputEmission,
            }),
        },
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk.clone(),
                    parameter_set_digest: digest.clone(),
                    credential_payload: asset_cred.clone(),
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        digest.clone(),
                        13,
                        17,
                    ),
                }),
            )),
        },
    ))
    .expect("Asset OutputEmission wrap succeeds");
    let out_asset_grant = poll_future_bounded(concrete.wrap(
        EnvelopeWrapParams {
            plan_params: EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            }),
        },
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk.clone(),
                    parameter_set_digest: digest.clone(),
                    credential_payload: asset_cred,
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        digest.clone(),
                        19,
                        23,
                    ),
                }),
            )),
        },
    ))
    .expect("Asset HolderAssistedGrantEmission wrap succeeds");
    let out_ent_emit = poll_future_bounded(concrete.wrap(
        EnvelopeWrapParams {
            plan_params: EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                commit_mode: SingleUseCommitMode::OutputEmission,
            }),
        },
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk.clone(),
                    parameter_set_digest: digest.clone(),
                    credential_payload: ent_cred.clone(),
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Entitlement,
                        digest.clone(),
                        29,
                        31,
                    ),
                }),
            )),
        },
    ))
    .expect("Entitlement OutputEmission wrap succeeds");
    let draws_after = entropy_sub.snapshot().expect("snapshot").emitted_draw_count;
    let resume_err = poll_future_bounded(concrete.wrap(
        EnvelopeWrapParams {
            plan_params: EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                commit_mode: SingleUseCommitMode::OutputEmission,
            }),
        },
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::ResumeByKey,
        },
    ))
    .expect_err("ResumeByKey must fail");
    let disallowed_grant_err = poll_future_bounded(concrete.wrap(
        EnvelopeWrapParams {
            plan_params: EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            }),
        },
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk,
                    parameter_set_digest: digest.clone(),
                    credential_payload: ent_cred,
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Entitlement,
                        digest.clone(),
                        37,
                        41,
                    ),
                }),
            )),
        },
    ))
    .expect_err("Entitlement HolderAssistedGrantEmission must fail");

    // Assert
    assert_eq!(draws_before, draws_after);
    let EnvelopeWrapOutput::RecipientDelivery(asset_emit) = out_asset_emit else {
        panic!("expected RecipientDelivery");
    };
    let EnvelopeWrapOutput::RecipientDelivery(asset_grant) = out_asset_grant else {
        panic!("expected RecipientDelivery");
    };
    let EnvelopeWrapOutput::RecipientDelivery(ent_emit) = out_ent_emit else {
        panic!("expected RecipientDelivery");
    };
    assert_eq!(
        asset_emit.wrapped_envelope.form_descriptor(),
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
    );
    assert_eq!(
        asset_emit.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        asset_emit.wrap_coins_commit_receipt.form_descriptor.scope(),
        SingleUseScope::AssetScope
    );
    assert_eq!(
        asset_grant.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        ent_emit.wrapped_envelope.form_descriptor(),
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
    );
    assert_eq!(
        ent_emit.wrap_coins_commit_receipt.form_descriptor.scope(),
        SingleUseScope::EntitlementScope
    );
    assert_eq!(
        resume_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Wrap,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        disallowed_grant_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::DisallowedWrapCommitMode {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
                    wrap_coins_scope: SingleUseScope::EntitlementScope,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
                make_bls12_381_wrap_coins(
                    CredentialForm::BonehBoyenBls12_381Entitlement,
                    digest.clone(),
                    37,
                    41,
                ),
            ),
        })
    );
    assert_recovers_committable_coins(
        disallowed_grant_err,
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Entitlement,
            digest,
            37,
            41,
        ),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
        SingleUseScope::EntitlementScope,
    );
} // wrap_succeeds_commits_coins_and_refuses_resume_and_unaccepted_forms_recovering_coins

// Covers: CR-04@v2, CR-07@v2, BRANCH-WRAP-REFUSE-INPUT-RECEIPT-RECOVER-COINS@v2
// Contract: wrap refuses malformed parameter_set_digest and mismatched credential/wrap-coins parameter_set_digest with whole outer EnvelopeError, downcast InputReceiptDecode { slot }, and intact single-use WrapCoinsProduct recovery.
// Arrange: healthy concrete with generated keypair, malformed parameter_set_digest, mismatched credential digest, and mismatched wrap-coins digest.
// Act: invoke wrap on each malformed/mismatched input case and recover WrapCoinsProduct by move.
// Assert: every refusal matches exact whole outer EnvelopeError, downcast InputReceiptDecode { slot }, and commits recovered WrapCoinsProduct cleanly.
#[test]
fn wrap_refuses_malformed_and_mismatched_input_receipts_recovering_coins() {
    // Arrange
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(305);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let pk = generate_keypair_bundle(&concrete, 0x63, 0x11).generated_public_key;
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let alt_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..ParameterSetDigestConstructorParamsOverrides::default()
    });
    let cred = make_valid_bls12_381_credential(
        CredentialForm::BonehBoyenBls12_381Asset,
        digest.clone(),
        3,
        5,
    );
    let params = EnvelopeWrapParams {
        plan_params: EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            commit_mode: SingleUseCommitMode::OutputEmission,
        }),
    };

    let bad_digest = draw_seeded_sample(
        arb_malformed_parameter_set_digest(digest.form_descriptor()),
        0x31,
    );

    // Act
    let bad_digest_err = poll_future_bounded(concrete.wrap(
        params,
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk.clone(),
                    parameter_set_digest: bad_digest,
                    credential_payload: cred.clone(),
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        digest.clone(),
                        11,
                        13,
                    ),
                }),
            )),
        },
    ))
    .expect_err("malformed digest must fail");
    let cred_mismatch_err = poll_future_bounded(concrete.wrap(
        params,
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk.clone(),
                    parameter_set_digest: digest.clone(),
                    credential_payload: make_valid_bls12_381_credential(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        alt_digest.clone(),
                        3,
                        5,
                    ),
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        digest.clone(),
                        11,
                        13,
                    ),
                }),
            )),
        },
    ))
    .expect_err("mismatched credential digest must fail");
    let coins_mismatch_err = poll_future_bounded(concrete.wrap(
        params,
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk,
                    parameter_set_digest: digest.clone(),
                    credential_payload: cred,
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        alt_digest.clone(),
                        17,
                        19,
                    ),
                }),
            )),
        },
    ))
    .expect_err("mismatched wrap-coins digest must fail");

    // Assert
    assert_member_concrete_refusal(
        &bad_digest_err,
        EnvelopeOperation::Wrap,
        ElgamalBls12_381RefusalDetail::InputReceiptDecode {
            slot: EnvelopeInputSlot::ParameterSetDigest,
        },
        Some(make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            11,
            13,
        )),
    );
    assert_recovers_committable_coins(
        bad_digest_err,
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            11,
            13,
        ),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        SingleUseScope::AssetScope,
    );
    assert_member_concrete_refusal(
        &cred_mismatch_err,
        EnvelopeOperation::Wrap,
        ElgamalBls12_381RefusalDetail::InputReceiptDecode {
            slot: EnvelopeInputSlot::CredentialPayload,
        },
        Some(make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            11,
            13,
        )),
    );
    assert_recovers_committable_coins(
        cred_mismatch_err,
        make_bls12_381_wrap_coins(CredentialForm::BonehBoyenBls12_381Asset, digest, 11, 13),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        SingleUseScope::AssetScope,
    );
    assert_member_concrete_refusal(
        &coins_mismatch_err,
        EnvelopeOperation::Wrap,
        ElgamalBls12_381RefusalDetail::InputReceiptDecode {
            slot: EnvelopeInputSlot::WrapCoins,
        },
        Some(make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            alt_digest.clone(),
            17,
            19,
        )),
    );
    assert_recovers_committable_coins(
        coins_mismatch_err,
        make_bls12_381_wrap_coins(CredentialForm::BonehBoyenBls12_381Asset, alt_digest, 17, 19),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        SingleUseScope::AssetScope,
    );
} // wrap_refuses_malformed_and_mismatched_input_receipts_recovering_coins
