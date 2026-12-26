//! Unit tests for `call_at_rest_cipher` post-dispatch error propagation, emitted output form validation, and success paths.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherPlanParamsOverrides, AtRestCiphertextConstructorParamsOverrides,
    AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestCustodySubject, AtRestInputSlotForms, AtRestPlaintextFormDescriptor,
    AtRestRecoverableInput, AtRestSealInputSlots, AtRestSealInputSlotsOverrides,
    MIN_ISSUED_AT_UNIX_MILLIS, build_at_rest_associated_data_context,
    build_at_rest_cipher_plan_params, build_at_rest_ciphertext_product,
    build_at_rest_seal_input_slots,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPostEffectDisposition, AtRestPreEffectDisposition,
    AtRestReceiptSlot, SampleAtRestMemberError,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput,
    AtRestCipherPayloadOverrides, AtRestEraseInput, AtRestEraseOutputOverrides, AtRestOpenInput,
    AtRestOpenOutputOverrides, AtRestSealInput, AtRestSealOutputOverrides,
    build_at_rest_cipher_payload, build_at_rest_erase_output, build_at_rest_open_input,
    build_at_rest_open_output, build_at_rest_seal_input, build_at_rest_seal_output,
};

use super::call_at_rest_cipher;
use super::mock::{AtRestCipherCallParamsOverrides, build_at_rest_cipher_call_params};
use super::test_support_port::{RoundTripTestPort, ScriptedTestPort, deps_for_port, poll_ready};

fn build_single_use_subject(fill: u8) -> AtRestCustodySubject {
    let secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    AtRestCustodySubject::SingleUseBuffer(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(vec![fill; AT_REST_AES_256_KEY_BYTES]),
                },
            ))),
        },
    ))
}

/// Covers: CR-07@v3, BRANCH-CALL-PORT-ERROR-PROPAGATED@v3
/// Contract: call_at_rest_cipher propagates Err(error) from IAtRestCipherPort::invoke unchanged, preserving opaque MemberSource downcasting and unconsumed single-use wrappers.
/// Arrange: a bound scripted port returning AtRestCipherError with SampleAtRestMemberError and moved unconsumed single-use subject on InFlightLease Seal.
/// Act: invoke call_at_rest_cipher, assert whole outer error equality, split unconsumed input, and downcast the opaque member source.
/// Assert: returned error equals expected outer error, downcast recovers SampleAtRestMemberError, and unconsumed single-use subject matches intact.
#[test]
fn port_error_propagated_unchanged_preserving_member_source_and_recovery() {
    // Arrange
    let member_err = SampleAtRestMemberError {
        member_identifier: AtRestCipherIdentifier::Aes256Gcm,
        operation: AtRestCipherOperation::Seal,
        offending_slot: AtRestReceiptSlot::PlaintextSubject,
    };
    let port = ScriptedTestPort::shared(move |port_params, payload| {
        Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: port_params.plan_params.operation,
            failure: AtRestCipherTypedFailure::PreEffectMember {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: Box::new(member_err),
                recoverable_input: payload.into_recoverable_input(),
            },
        }))
    });
    let deps = deps_for_port(AtRestCipherIdentifier::Aes256Gcm, port);
    let subject = build_single_use_subject(0x4E);
    let plaintext_form = subject.form_descriptor();
    let params = build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Seal),
                purpose: Some(AtRestCustodyPurpose::InFlightLease),
                device_role: Some(None),
                ..Default::default()
            },
        )),
        expected_input_slots: Some(AtRestInputSlotForms::Seal(AtRestSealInputSlots {
            plaintext_form,
            context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            pairwise_session_key_form: None,
        })),
        ..Default::default()
    });
    let payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(AtRestSealInput {
                subject,
                context: build_at_rest_associated_data_context(
                    AtRestContextConstructorParamsOverrides {
                        form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                        view: None,
                    },
                ),
                pairwise_session_key: None,
            }),
        )),
        ..Default::default()
    });

    // Act
    let err = poll_ready(call_at_rest_cipher(&deps, params, payload))
        .expect_err("port error must propagate");

    // Assert
    let expected = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: AtRestCipherOperation::Seal,
        failure: AtRestCipherTypedFailure::PreEffectMember {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: Box::new(member_err),
            recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
                build_single_use_subject(0x4E),
            )),
        },
    });
    assert_eq!(err, expected);
    let split = err.split_unconsumed_input();
    assert_eq!(
        split
            .error
            .downcast_member_source::<SampleAtRestMemberError>(),
        Some(&member_err)
    );
    assert_eq!(
        split
            .unconsumed_input
            .and_then(|rec| rec.into_parts().subject),
        Some(build_single_use_subject(0x4E))
    );
} // port_error_propagated_unchanged_preserving_member_source_and_recovery

/// Covers: CR-07@v3, BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH@v3
/// Contract: call_at_rest_cipher refuses outputs with completed_at_unix_millis == 0, wrong arm/descriptor, or mismatched single_use_commit_receipt presence, classifying Open as ValueRefusal and Seal/Erase as SettledPostEffectFailure with recoverable_input == None.
/// Arrange: scripted ports emitting zero completion timestamps, wrong ciphertext form, missing single-use commit receipt, wrong Open subject form, and wrong Erase receipt arm.
/// Act: invoke call_at_rest_cipher across all mismatch cases.
/// Assert: each returns the exact whole expected AtRestCipherError with expected disposition, AtRestReceiptSlot, and recoverable_input == None.
#[test]
fn emitted_output_form_and_timestamp_mismatches_refused_with_operation_disposition() {
    // Arrange
    let seal_params = build_at_rest_cipher_call_params(Default::default());
    let zero_ts_seal_port = ScriptedTestPort::shared(|_, _| {
        Ok(AtRestCipherOutput::SealedCiphertext(
            build_at_rest_seal_output(AtRestSealOutputOverrides {
                completed_at_unix_millis: Some(0),
                ..Default::default()
            }),
        ))
    });
    let wrong_ct_form_port = ScriptedTestPort::shared(|_, _| {
        let wrong_ct =
            build_at_rest_ciphertext_product(AtRestCiphertextConstructorParamsOverrides {
                form_descriptor: Some(
                    crate::declaration::AtRestCiphertextFormDescriptor::HolderKeyringBlob {
                        suite:
                            crate::declaration::AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                        context_form: AtRestContextFormDescriptor::HolderKeyringRootPq,
                        plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
                            secret_form: SecretFormDescriptor::WrappingKey {
                                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                            },
                        },
                    },
                ),
                view: None,
            });
        Ok(AtRestCipherOutput::SealedCiphertext(
            build_at_rest_seal_output(AtRestSealOutputOverrides {
                ciphertext: Some(wrong_ct),
                ..Default::default()
            }),
        ))
    });
    let missing_receipt_port = ScriptedTestPort::shared(|port_params, _| {
        let AtRestInputSlotForms::Seal(slots) = port_params.expected_input_slots else {
            panic!("expected Seal slots");
        };
        let ct_form = crate::declaration::AtRestCiphertextFormDescriptor::resolve(
            port_params.plan_params.suite,
            slots.context_form,
            slots.plaintext_form,
        )
        .expect("valid ct form");
        Ok(AtRestCipherOutput::SealedCiphertext(
            build_at_rest_seal_output(AtRestSealOutputOverrides {
                ciphertext: Some(build_at_rest_ciphertext_product(
                    AtRestCiphertextConstructorParamsOverrides {
                        form_descriptor: Some(ct_form),
                        view: None,
                    },
                )),
                single_use_commit_receipt: Some(None),
                ..Default::default()
            }),
        ))
    });
    let wrong_open_port = ScriptedTestPort::shared(|_, _| {
        Ok(AtRestCipherOutput::OpenedPlaintext(
            build_at_rest_open_output(AtRestOpenOutputOverrides {
                subject: Some(build_single_use_subject(0x55)),
                ..Default::default()
            }),
        ))
    });
    let wrong_erase_port = ScriptedTestPort::shared(|_, _| {
        Ok(AtRestCipherOutput::SealedCiphertext(
            build_at_rest_seal_output(Default::default()),
        ))
    });

    // Single-use seal params
    let su_subject = build_single_use_subject(0x33);
    let su_seal_params = build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Seal),
                purpose: Some(AtRestCustodyPurpose::InFlightLease),
                device_role: Some(None),
                ..Default::default()
            },
        )),
        expected_input_slots: Some(AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
            AtRestSealInputSlotsOverrides {
                plaintext_form: Some(su_subject.form_descriptor()),
                context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                pairwise_session_key_form: Some(None),
            },
        ))),
        ..Default::default()
    });
    let open_params = build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Open),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let erase_params = build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Erase),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let err_zero_ts = poll_ready(call_at_rest_cipher(
        &deps_for_port(AtRestCipherIdentifier::Aes256Gcm, zero_ts_seal_port),
        seal_params,
        build_at_rest_cipher_payload(Default::default()),
    ))
    .expect_err("zero completion timestamp must refuse");
    let err_wrong_ct = poll_ready(call_at_rest_cipher(
        &deps_for_port(AtRestCipherIdentifier::Aes256Gcm, wrong_ct_form_port),
        seal_params,
        build_at_rest_cipher_payload(Default::default()),
    ))
    .expect_err("mismatched ciphertext form must refuse");
    let err_missing_receipt = poll_ready(call_at_rest_cipher(
        &deps_for_port(AtRestCipherIdentifier::Aes256Gcm, missing_receipt_port),
        su_seal_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Seal(AtRestSealInput {
                    subject: su_subject,
                    context: build_at_rest_associated_data_context(
                        AtRestContextConstructorParamsOverrides {
                            form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                            view: None,
                        },
                    ),
                    pairwise_session_key: None,
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("missing single-use commit receipt must refuse");
    let err_wrong_open = poll_ready(call_at_rest_cipher(
        &deps_for_port(AtRestCipherIdentifier::Aes256Gcm, wrong_open_port),
        open_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(build_at_rest_open_input(Default::default())),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("mismatched opened subject form must refuse");
    let err_wrong_erase = poll_ready(call_at_rest_cipher(
        &deps_for_port(AtRestCipherIdentifier::Aes256Gcm, wrong_erase_port),
        erase_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect_err("mismatched erase output arm must refuse");

    // Assert
    assert_eq!(
        err_zero_ts,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Seal,
            failure: AtRestCipherTypedFailure::PostEffectRefusal {
                disposition: AtRestPostEffectDisposition::SettledPostEffect,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::ClockTimestamp,
                },
            },
        })
    );
    assert_eq!(
        err_wrong_ct,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Seal,
            failure: AtRestCipherTypedFailure::PostEffectRefusal {
                disposition: AtRestPostEffectDisposition::SettledPostEffect,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::Ciphertext,
                },
            },
        })
    );
    assert_eq!(
        err_missing_receipt,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Seal,
            failure: AtRestCipherTypedFailure::PostEffectRefusal {
                disposition: AtRestPostEffectDisposition::SettledPostEffect,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::PlaintextSubject,
                },
            },
        })
    );
    assert_eq!(
        err_wrong_open,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Open,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::PlaintextSubject,
                },
                recoverable_input: None,
            },
        })
    );
    assert_eq!(
        err_wrong_erase,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Erase,
            failure: AtRestCipherTypedFailure::PostEffectRefusal {
                disposition: AtRestPostEffectDisposition::SettledPostEffect,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::ErasureReceipt,
                },
            },
        })
    );
} // emitted_output_form_and_timestamp_mismatches_refused_with_operation_disposition

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CALL-SUCCESS@v3
/// Contract: call_at_rest_cipher admits valid Seal, Open, Erase, and ResumeByKey calls whose outputs satisfy completed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS and match computed output forms.
/// Arrange: a bound RoundTripTestPort for Seal->Open->Erase round-trip and a scripted ResumeByKey port returning a valid Erase output at MIN_ISSUED_AT_UNIX_MILLIS.
/// Act: invoke call_at_rest_cipher for Seal, Open, Erase, and ResumeByKey.
/// Assert: Seal emits matching ciphertext, Open reconstructs equal secret subject, Erase emits validated receipt, and ResumeByKey returns Ok at MIN_ISSUED_AT_UNIX_MILLIS.
#[test]
fn call_at_rest_cipher_succeeds_across_seal_open_erase_and_resume() {
    // Arrange
    let port = RoundTripTestPort::canonical();
    let deps = deps_for_port(AtRestCipherIdentifier::Aes256Gcm, port);
    let seal_input = build_at_rest_seal_input(Default::default());
    let context = seal_input.context.clone();
    let seal_params = build_at_rest_cipher_call_params(Default::default());

    // Act: Seal
    let seal_out = poll_ready(call_at_rest_cipher(
        &deps,
        seal_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            call_started_at_unix_millis: Some(MIN_ISSUED_AT_UNIX_MILLIS),
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Seal(seal_input),
            )),
            ..Default::default()
        }),
    ))
    .expect("Seal must succeed");
    let AtRestCipherOutput::SealedCiphertext(sealed) = seal_out else {
        panic!("expected SealedCiphertext");
    };

    // Act: Open
    let open_params = build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Open),
                ..Default::default()
            },
        )),
        expected_input_slots: Some(AtRestInputSlotForms::Open(
            crate::declaration::AtRestOpenInputSlots {
                ciphertext_form: sealed.ciphertext.form_descriptor(),
                context_form: context.form_descriptor(),
                pairwise_session_key_form: None,
            },
        )),
        ..Default::default()
    });
    let open_out = poll_ready(call_at_rest_cipher(
        &deps,
        open_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(AtRestOpenInput {
                    ciphertext: sealed.ciphertext.clone(),
                    context: context.clone(),
                    pairwise_session_key: None,
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("Open must succeed");

    // Act: Erase
    let erase_params = build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Erase),
                ..Default::default()
            },
        )),
        expected_input_slots: Some(AtRestInputSlotForms::Erase(
            crate::declaration::AtRestEraseInputSlots {
                ciphertext_form: sealed.ciphertext.form_descriptor(),
                context_form: context.form_descriptor(),
                erasure_reason: crate::declaration::AtRestErasureReason::DeviceRevoked,
            },
        )),
        ..Default::default()
    });
    let erase_out = poll_ready(call_at_rest_cipher(
        &deps,
        erase_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Erase(AtRestEraseInput {
                    ciphertext: sealed.ciphertext,
                    context,
                    erasure_reason: crate::declaration::AtRestErasureReason::DeviceRevoked,
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("Erase must succeed");

    // Act: ResumeByKey at MIN_ISSUED_AT_UNIX_MILLIS
    let resume_port = ScriptedTestPort::shared(|_, _| {
        let receipt_form = crate::declaration::AtRestErasureReceiptFormDescriptor::resolve(
            crate::declaration::AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
        );
        let erasure_receipt = crate::declaration::build_at_rest_erasure_receipt_product(
            crate::declaration::AtRestErasureReceiptConstructorParamsOverrides {
                form_descriptor: Some(receipt_form),
                view: None,
            },
        );
        Ok(AtRestCipherOutput::ErasureConfirmed(
            build_at_rest_erase_output(AtRestEraseOutputOverrides {
                erasure_receipt: Some(erasure_receipt),
                completed_at_unix_millis: Some(MIN_ISSUED_AT_UNIX_MILLIS),
            }),
        ))
    });
    let resume_out = poll_ready(call_at_rest_cipher(
        &deps_for_port(AtRestCipherIdentifier::Aes256Gcm, resume_port),
        erase_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            call_started_at_unix_millis: Some(MIN_ISSUED_AT_UNIX_MILLIS),
            envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect("ResumeByKey Erase must succeed");

    // Assert
    assert!(sealed.single_use_commit_receipt.is_none());
    assert!(sealed.completed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS);
    let AtRestCipherOutput::OpenedPlaintext(opened) = open_out else {
        panic!("expected OpenedPlaintext");
    };
    assert_eq!(
        opened.subject,
        build_at_rest_seal_input(Default::default()).subject
    );
    assert!(matches!(erase_out, AtRestCipherOutput::ErasureConfirmed(_)));
    assert_eq!(
        resume_out.completed_at_unix_millis(),
        MIN_ISSUED_AT_UNIX_MILLIS
    );
} // call_at_rest_cipher_succeeds_across_seal_open_erase_and_resume
