//! Unit tests for [`call_envelope`] pre-dispatch `UnselectedIdentifier` and `OperationMismatch` refusals, all four operation dispatches (`GenerateKeys`, `VerifyPop`, `Wrap`, and `Unwrap`) across recipient and `Q17g` pairwise roles, opaque member-error propagation, and single-use `WrapCoinsProduct` move recovery.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
    MlKem1024PairwiseWrapCoinsViewOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_ml_kem_1024_pairwise_wrap_coins_view, build_wrap_coins_product,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeOperation, EnvelopeStagePlanParams,
    PairwiseGenerateKeysPlanParamsOverrides, PairwiseHpkeKemId,
    PairwiseVerifyPopPlanParamsOverrides, PairwiseWrapPlanParamsOverrides,
    RecipientVerifyPopPlanParamsOverrides, RecipientWrapPlanParamsOverrides,
    build_pairwise_generate_keys_plan_params, build_pairwise_verify_pop_plan_params,
    build_pairwise_wrap_plan_params, build_recipient_verify_pop_plan_params,
    build_recipient_wrap_plan_params,
};
use crate::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs, SampleEnvelopeMemberError,
    SampleEnvelopeMemberErrorOverrides, build_sample_envelope_member_error,
};
use crate::port::{
    EnvelopeGenerateKeysInput, EnvelopeUnwrapInput, EnvelopeVerifyPopInput, EnvelopeWrapInput,
    PairwiseGenerateKeysInputOverrides, PairwiseVerifyPopInputOverrides,
    PairwiseWrapInputOverrides, RecipientUnwrapInputOverrides, RecipientVerifyPopInputOverrides,
    RecipientWrapInputOverrides, build_pairwise_generate_keys_input,
    build_pairwise_verify_pop_input, build_pairwise_wrap_input, build_recipient_unwrap_input,
    build_recipient_verify_pop_input, build_recipient_wrap_input,
};

use super::mock_runner_common::poll_call_future_bounded;
use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::{
    CallEnvelopeFn, EnvelopeCallDepsOverrides, EnvelopeCallInput, EnvelopeCallInvocation,
    EnvelopeCallOutput, EnvelopeCallParamsOverrides, EnvelopeCallPayloadOverrides,
    EnvelopeMemberMap, build_envelope_call_deps, build_envelope_call_params,
    build_envelope_call_payload, call_envelope,
};

/// Covers: CR-04@v3, IW-05@v3, BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER@v3
/// Contract: call_envelope refuses invocation of an EnvelopeIdentifier absent from deps.members ahead of port dispatch via EnvelopeError::new, returning ValueRefusal with UnselectedIdentifier and preserving any unconsumed single-use WrapCoinsProduct by move with secret-free Debug/Display output.
/// Arrange: an EnvelopeCallDeps registering only MlweCat5, an unselected MlKem1024 PairwiseWrap call carrying move-only WrapCoinsProduct with ASCII secret marker "UNSELECTED_PAIRWISE_COIN_32BYTE!", and an unselected DualMlweElgamalBls12_381 GenerateKeys call.
/// Act: poll call_envelope on both unselected identifier calls and extract unconsumed WrapCoinsProduct by move from the PairwiseWrap refusal.
/// Assert: both calls return exact whole ValueRefusal UnselectedIdentifier EnvelopeError values, Debug/Display omit the secret marker, the PairwiseWrap error recovers the exact constant-time-equal WrapCoinsProduct, and the GenerateKeys error carries None for unconsumed wrap coins.
#[test]
fn call_envelope_refuses_unselected_identifier_and_recovers_single_use_wrap_coins() {
    // Arrange
    let entry_fn: CallEnvelopeFn = call_envelope;
    let deps = TestConcreteEnvelopePort::build_deps_for(
        EnvelopeIdentifier::MlweCat5,
        TestPortFaultMode::Compliant,
    );
    let secret_coin = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(b"UNSELECTED_PAIRWISE_COIN_32BYTE!".to_vec()),
    });
    let wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
                transcript_digest: None,
                hedged_mlkem_coin_m: Some(secret_coin.clone()),
            }),
        )),
    });
    let expected_recovered_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_wrap_coins_view(
                    MlKem1024PairwiseWrapCoinsViewOverrides {
                        transcript_digest: None,
                        hedged_mlkem_coin_m: Some(secret_coin),
                    },
                ),
            )),
        });

    let pairwise_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
            build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides::default()),
        )),
    });
    let pairwise_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::PairwiseDevicePairing(
                build_pairwise_wrap_input(PairwiseWrapInputOverrides {
                    wrap_coins: Some(wrap_coins),
                    ..PairwiseWrapInputOverrides::default()
                }),
            ))),
        ))),
    });

    let keygen_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::DualMlweElgamalBls12_381),
        plan_params: None,
    });
    let keygen_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides::default());

    // Act
    let wrap_result = poll_call_future_bounded(entry_fn(&deps, pairwise_params, pairwise_payload))
        .expect("immediate UnselectedIdentifier future resolves");
    let keygen_result = poll_call_future_bounded(entry_fn(&deps, keygen_params, keygen_payload))
        .expect("immediate UnselectedIdentifier future resolves");

    // Assert
    let expected_wrap_err = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
        cause: EnvelopeInfallibleErrorCause::UnselectedIdentifier {
            identifier: EnvelopeIdentifier::MlKem1024,
        },
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            }),
        ),
    });
    let expected_keygen_err = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
        cause: EnvelopeInfallibleErrorCause::UnselectedIdentifier {
            identifier: EnvelopeIdentifier::DualMlweElgamalBls12_381,
        },
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
    });

    let actual_wrap_err = wrap_result.expect_err("unselected MlKem1024 must fail closed");
    let debug_text = format!("{actual_wrap_err:?}");
    let display_text = format!("{actual_wrap_err}");
    assert!(!debug_text.contains("UNSELECTED_PAIRWISE_COIN_32BYTE!"));
    assert!(!display_text.contains("UNSELECTED_PAIRWISE_COIN_32BYTE!"));
    assert_eq!(actual_wrap_err, expected_wrap_err);
    assert_eq!(
        actual_wrap_err.into_unconsumed_wrap_coins(),
        Some(expected_recovered_coins)
    );

    let actual_keygen_err = keygen_result.expect_err("unselected DualMlwe member must fail closed");
    assert_eq!(actual_keygen_err, expected_keygen_err);
    assert_eq!(actual_keygen_err.into_unconsumed_wrap_coins(), None);
} // call_envelope_refuses_unselected_identifier_and_recovers_single_use_wrap_coins

/// Covers: CR-04@v3, IW-05@v3, BRANCH-CALL-REFUSE-OPERATION-MISMATCH@v3
/// Contract: when deps.members contains params.identifier and payload.invocation is Fresh(input) with input.operation() != params.plan_params.operation(), call_envelope refuses ahead of port dispatch with ValueRefusal OperationMismatch and recovers any unconsumed WrapCoinsProduct by move.
/// Arrange: a NeverResolve registered MlweCat5 port (proving pre-dispatch refusal without polling the member), a RecipientGenerateKeys plan paired with a RecipientWrap input carrying WrapCoinsProduct, and a RecipientWrap plan paired with a RecipientUnwrap input.
/// Act: poll call_envelope on both mismatched operation pairs.
/// Assert: both calls resolve immediately on the first poll without hanging on NeverResolve, equal the expected OperationMismatch EnvelopeError values, and preserve the unconsumed C12MpCat5AssetMlwe WrapCoinsProduct by move on the Wrap input.
#[test]
fn call_envelope_refuses_operation_mismatch_ahead_of_member_dispatch_and_recovers_wrap_coins() {
    // Arrange
    let deps = TestConcreteEnvelopePort::build_deps_for(
        EnvelopeIdentifier::MlweCat5,
        TestPortFaultMode::NeverResolve,
    );
    let wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        view: None,
    });
    let expected_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        view: None,
    });

    let keygen_plan_params = build_envelope_call_params(EnvelopeCallParamsOverrides::default());
    let wrap_input_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::RecipientDelivery(
                build_recipient_wrap_input(RecipientWrapInputOverrides {
                    wrap_coins: Some(wrap_coins),
                    ..RecipientWrapInputOverrides::default()
                }),
            ))),
        ))),
    });

    let wrap_plan_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlweCat5),
        plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
            build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides::default()),
        )),
    });
    let unwrap_input_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(
                build_recipient_unwrap_input(RecipientUnwrapInputOverrides::default()),
            )),
        ))),
    });

    // Act
    let first_mismatch =
        poll_call_future_bounded(call_envelope(&deps, keygen_plan_params, wrap_input_payload))
            .expect("OperationMismatch resolves immediately without polling NeverResolve port");
    let second_mismatch =
        poll_call_future_bounded(call_envelope(&deps, wrap_plan_params, unwrap_input_payload))
            .expect("OperationMismatch resolves immediately without polling NeverResolve port");

    // Assert
    let expected_first_err = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
        cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
            reason: EnvelopeReceiptRefusalReason::OperationMismatch {
                expected_operation: EnvelopeOperation::GenerateKeys,
                received_operation: EnvelopeOperation::Wrap,
            },
        },
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            }),
        ),
    });
    let expected_second_err = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
        cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
            reason: EnvelopeReceiptRefusalReason::OperationMismatch {
                expected_operation: EnvelopeOperation::Wrap,
                received_operation: EnvelopeOperation::Unwrap,
            },
        },
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
    });

    let err_one = first_mismatch.expect_err("GenerateKeys plan with Wrap input must fail");
    assert_eq!(err_one, expected_first_err);
    assert_eq!(err_one.into_unconsumed_wrap_coins(), Some(expected_coins));

    let err_two = second_mismatch.expect_err("Wrap plan with Unwrap input must fail");
    assert_eq!(err_two, expected_second_err);
    assert_eq!(err_two.into_unconsumed_wrap_coins(), None);
} // call_envelope_refuses_operation_mismatch_ahead_of_member_dispatch_and_recovers_wrap_coins

/// Covers: CR-04@v3, IW-05@v3, BRANCH-CALL-DISPATCH-GENERATE-KEYS@v3, BRANCH-CALL-DISPATCH-VERIFY-POP@v3
/// Contract: call_envelope dispatches GenerateKeys and VerifyPop across RecipientDelivery and PairwiseDevicePairing for Fresh and ResumeByKey invocations, wrapping Ok outputs in EnvelopeCallOutput::{GenerateKeys, VerifyPop} and propagating member Err(EnvelopeError) values intact with reference-recoverable opaque sources.
/// Arrange: compliant and failing MlweCat5 and MlKem1024 member maps paired with Fresh RecipientDelivery, Fresh PairwiseDevicePairing, and ResumeByKey payloads for GenerateKeys and VerifyPop.
/// Act: poll call_envelope across recipient and pairwise Fresh calls, ResumeByKey calls, and member-error calls for GenerateKeys and VerifyPop.
/// Assert: Fresh calls return Ok(EnvelopeCallOutput::GenerateKeys) and Ok(EnvelopeCallOutput::VerifyPop) with matching forms and channel roles, ResumeByKey propagates UnsupportedKeyOnlyResume intact, and member failures preserve outer equality and downcast_member_source_ref::<SampleEnvelopeMemberError>().
#[test]
fn call_envelope_dispatches_generate_keys_and_verify_pop_across_roles_and_propagates_errors() {
    // Arrange
    let mut compliant_members = EnvelopeMemberMap::new();
    compliant_members.insert(
        EnvelopeIdentifier::MlweCat5,
        TestConcreteEnvelopePort::new_handle(
            EnvelopeIdentifier::MlweCat5,
            TestPortFaultMode::Compliant,
        ),
    );
    compliant_members.insert(
        EnvelopeIdentifier::MlKem1024,
        TestConcreteEnvelopePort::new_handle(
            EnvelopeIdentifier::MlKem1024,
            TestPortFaultMode::Compliant,
        ),
    );
    let compliant_deps = build_envelope_call_deps(EnvelopeCallDepsOverrides {
        members: Some(compliant_members),
    });
    let failing_deps = TestConcreteEnvelopePort::build_deps_for(
        EnvelopeIdentifier::MlweCat5,
        TestPortFaultMode::FailAcceptedCall,
    );

    let rec_gen_params = build_envelope_call_params(EnvelopeCallParamsOverrides::default());
    let rec_gen_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides::default());
    let pw_gen_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseGenerateKeys(
            build_pairwise_generate_keys_plan_params(
                PairwiseGenerateKeysPlanParamsOverrides::default(),
            ),
        )),
    });
    let pw_gen_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::PairwiseDevicePairing(
                build_pairwise_generate_keys_input(PairwiseGenerateKeysInputOverrides::default()),
            )),
        ))),
    });
    let gen_resume_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::ResumeByKey),
    });

    let rec_pop_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlweCat5),
        plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
            build_recipient_verify_pop_plan_params(RecipientVerifyPopPlanParamsOverrides::default()),
        )),
    });
    let rec_pop_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(
                build_recipient_verify_pop_input(RecipientVerifyPopInputOverrides::default()),
            )),
        ))),
    });
    let pw_pop_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseVerifyPop(
            build_pairwise_verify_pop_plan_params(PairwiseVerifyPopPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
            }),
        )),
    });
    let pw_pop_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::PairwiseDevicePairing(
                build_pairwise_verify_pop_input(PairwiseVerifyPopInputOverrides::default()),
            )),
        ))),
    });
    let pop_resume_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::ResumeByKey),
    });

    // Act
    let rec_gen_out = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        rec_gen_params,
        rec_gen_payload,
    ))
    .expect("ready")
    .expect("recipient generate_keys succeeds");
    let pw_gen_out = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        pw_gen_params,
        pw_gen_payload,
    ))
    .expect("ready")
    .expect("pairwise generate_keys succeeds");
    let gen_resume_err = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        rec_gen_params,
        gen_resume_payload,
    ))
    .expect("ready")
    .expect_err("ResumeByKey refused");
    let gen_member_err = poll_call_future_bounded(call_envelope(
        &failing_deps,
        rec_gen_params,
        build_envelope_call_payload(EnvelopeCallPayloadOverrides::default()),
    ))
    .expect("ready")
    .expect_err("failing port propagates member error");

    let rec_pop_out = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        rec_pop_params,
        rec_pop_payload,
    ))
    .expect("ready")
    .expect("recipient verify_pop succeeds");
    let pw_pop_out = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        pw_pop_params,
        pw_pop_payload,
    ))
    .expect("ready")
    .expect("pairwise verify_pop succeeds");
    let pop_resume_err = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        rec_pop_params,
        pop_resume_payload,
    ))
    .expect("ready")
    .expect_err("verify_pop ResumeByKey refused");
    let pop_member_err = poll_call_future_bounded(call_envelope(
        &failing_deps,
        rec_pop_params,
        build_envelope_call_payload(EnvelopeCallPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
                EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(
                    build_recipient_verify_pop_input(RecipientVerifyPopInputOverrides::default()),
                )),
            ))),
        }),
    ))
    .expect("ready")
    .expect_err("verify_pop member failure propagated");

    // Assert
    assert_eq!(rec_gen_out.operation(), EnvelopeOperation::GenerateKeys);
    assert_eq!(
        rec_gen_out.channel_role(),
        EnvelopeChannelRole::RecipientDelivery
    );
    assert_eq!(pw_gen_out.operation(), EnvelopeOperation::GenerateKeys);
    assert_eq!(
        pw_gen_out.channel_role(),
        EnvelopeChannelRole::PairwiseDevicePairing
    );
    if let EnvelopeCallOutput::GenerateKeys(
        crate::port::EnvelopeGenerateKeysOutput::PairwiseDevicePairing(pw),
    ) = pw_gen_out
    {
        assert_eq!(
            pw.generated_public_key.form_descriptor(),
            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
        );
    } else {
        panic!("expected PairwiseDevicePairing GenerateKeys output");
    }

    assert_eq!(
        gen_resume_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::GenerateKeys,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    let expected_gen_sample =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlweCat5),
            operation: Some(EnvelopeOperation::GenerateKeys),
        });
    assert_eq!(
        gen_member_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(
                expected_gen_sample.clone()
            )),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        gen_member_err.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_gen_sample)
    );

    assert_eq!(rec_pop_out.operation(), EnvelopeOperation::VerifyPop);
    assert_eq!(
        rec_pop_out.channel_role(),
        EnvelopeChannelRole::RecipientDelivery
    );
    assert_eq!(pw_pop_out.operation(), EnvelopeOperation::VerifyPop);
    assert_eq!(
        pw_pop_out.channel_role(),
        EnvelopeChannelRole::PairwiseDevicePairing
    );
    assert_eq!(
        pop_resume_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::VerifyPop,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    let expected_pop_sample =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlweCat5),
            operation: Some(EnvelopeOperation::VerifyPop),
        });
    assert_eq!(
        pop_member_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(
                expected_pop_sample.clone()
            )),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        pop_member_err.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_pop_sample)
    );
} // call_envelope_dispatches_generate_keys_and_verify_pop_across_roles_and_propagates_errors
