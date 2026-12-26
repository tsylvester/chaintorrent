//! Unit tests for `call_at_rest_cipher` pre-dispatch guards (`UnselectedIdentifier`, zero start timestamp, and canonical expected-slot acceptance).

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherPlanParamsOverrides, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestCustodySubject, AtRestEraseInputSlotsOverrides, AtRestErasureReason,
    AtRestInputSlotForms, AtRestKeyBindingMode, AtRestOpenInputSlotsOverrides,
    AtRestPlaintextFormDescriptor, AtRestRecoverableInput, AtRestSealInputSlots,
    AtRestSealInputSlotsOverrides, DeviceCustodyRole, build_at_rest_cipher_plan_params,
    build_at_rest_erase_input_slots, build_at_rest_open_input_slots,
    build_at_rest_seal_input_slots,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition, AtRestReceiptSlot,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayloadOverrides,
    AtRestSealInputOverrides, build_at_rest_cipher_payload, build_at_rest_seal_input,
};

use super::call_at_rest_cipher;
use super::interface::AtRestCipherCallParams;
use super::mock::{
    AtRestCipherCallParamsOverrides, build_at_rest_cipher_call_deps,
    build_at_rest_cipher_call_params,
};
use super::test_support_port::{ScriptedTestPort, deps_for_port, poll_ready};

fn build_single_use_issuance_subject(fill: u8) -> AtRestCustodySubject {
    let secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![fill; AT_REST_AES_256_KEY_BYTES]),
    });
    AtRestCustodySubject::SingleUseBuffer(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(secret)),
        },
    ))
}

/// Covers: CR-07@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: call_at_rest_cipher refuses an unbound AtRestCipherIdentifier under both Fresh and ResumeByKey with PreEffectFailure and recovers unconsumed single-use and pairwise wrappers intact.
/// Arrange: empty AtRestCipherCallDeps, a Fresh(Seal) payload carrying single-use and pairwise wrappers, and a ResumeByKey payload.
/// Act: invoke call_at_rest_cipher for both payloads and poll the returned futures.
/// Assert: both return whole expected AtRestCipherError (PreEffectFailure, UnselectedIdentifier); Fresh recovers both wrappers identically while ResumeByKey returns None.
#[test]
fn unselected_identifier_refuses_and_recovers_wrappers_across_envelopes() {
    // Arrange
    let deps = build_at_rest_cipher_call_deps(BTreeMap::new(), Default::default());
    let params = build_at_rest_cipher_call_params(Default::default());
    let session_key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let fresh_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                subject: Some(build_single_use_issuance_subject(0x5A)),
                context: None,
                pairwise_session_key: Some(Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(session_key_form),
                        secret_bytes: Some(vec![0x6B; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
            })),
        )),
        ..Default::default()
    });
    let resume_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let fresh_err = poll_ready(call_at_rest_cipher(&deps, params, fresh_payload))
        .expect_err("unbound member must refuse Fresh payload");
    let resume_err = poll_ready(call_at_rest_cipher(&deps, params, resume_payload))
        .expect_err("unbound member must refuse ResumeByKey payload");

    // Assert
    let expected_fresh = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: params.plan_params.operation,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            detail: AtRestLiveRefusalDetail::UnselectedIdentifier {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            },
            recoverable_input: Some(AtRestRecoverableInput::SubjectWithPairwise {
                subject: build_single_use_issuance_subject(0x5A),
                pairwise_session_key: build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(session_key_form),
                        secret_bytes: Some(vec![0x6B; AT_REST_AES_256_KEY_BYTES]),
                    },
                ),
            }),
        },
    });
    let expected_resume = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: params.plan_params.operation,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            detail: AtRestLiveRefusalDetail::UnselectedIdentifier {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            },
            recoverable_input: None,
        },
    });
    assert_eq!(fresh_err, expected_fresh);
    assert_eq!(resume_err, expected_resume);
    let recovered = fresh_err
        .into_unconsumed_input()
        .expect("Fresh refusal must preserve unconsumed wrappers");
    let parts = recovered.into_parts();
    assert_eq!(parts.subject, Some(build_single_use_issuance_subject(0x5A)));
    assert_eq!(
        parts.pairwise_session_key,
        Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(session_key_form),
                secret_bytes: Some(vec![0x6B; AT_REST_AES_256_KEY_BYTES]),
            },
        ))
    );
    assert!(resume_err.into_unconsumed_input().is_none());
} // unselected_identifier_refuses_and_recovers_wrappers_across_envelopes

/// Covers: CR-07@v3, BRANCH-CALL-ZERO-START-TIMESTAMP-REFUSED@v3
/// Contract: call_at_rest_cipher refuses call_started_at_unix_millis == 0 on AtRestReceiptSlot::ClockTimestamp before slot acceptance or port dispatch and recovers unconsumed wrappers intact.
/// Arrange: a bound port that panics if invoked, valid params, and both Fresh(Seal) and ResumeByKey payloads with call_started_at_unix_millis == 0.
/// Act: invoke call_at_rest_cipher for both payloads and poll the returned futures.
/// Assert: both return whole expected ValueRefusal on AtRestReceiptSlot::ClockTimestamp without calling the port; Fresh recovers its single-use subject intact.
#[test]
fn zero_start_timestamp_refused_before_port_dispatch_with_recovery() {
    // Arrange
    let guard_port = ScriptedTestPort::shared(|_, _| {
        panic!("port must not be called when call_started_at_unix_millis == 0")
    });
    let deps = deps_for_port(AtRestCipherIdentifier::Aes256Gcm, guard_port);
    let params = build_at_rest_cipher_call_params(Default::default());
    let fresh_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        call_started_at_unix_millis: Some(0),
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                subject: Some(build_single_use_issuance_subject(0x7C)),
                context: None,
                pairwise_session_key: Some(None),
            })),
        )),
        ..Default::default()
    });
    let resume_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        call_started_at_unix_millis: Some(0),
        envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let fresh_err = poll_ready(call_at_rest_cipher(&deps, params, fresh_payload))
        .expect_err("zero timestamp must refuse Fresh payload");
    let resume_err = poll_ready(call_at_rest_cipher(&deps, params, resume_payload))
        .expect_err("zero timestamp must refuse ResumeByKey payload");

    // Assert
    let expected_fresh = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: params.plan_params.operation,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::ClockTimestamp,
            },
            recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
                build_single_use_issuance_subject(0x7C),
            )),
        },
    });
    let expected_resume = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: params.plan_params.operation,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::ClockTimestamp,
            },
            recoverable_input: None,
        },
    });
    assert_eq!(fresh_err, expected_fresh);
    assert_eq!(resume_err, expected_resume);
    let recovered = fresh_err
        .into_unconsumed_input()
        .expect("single-use subject recovered");
    assert_eq!(
        recovered.into_parts().subject,
        Some(build_single_use_issuance_subject(0x7C))
    );
} // zero_start_timestamp_refused_before_port_dispatch_with_recovery

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CALL-EXPECTED-SLOTS-REFUSED@v3
/// Contract: call_at_rest_cipher maps canonical acceptance refusals deterministically to AssociatedDataContext, PairwiseSessionKey, Ciphertext, ErasureReason, and PlaintextSubject without calling the port and preserves unconsumed wrappers.
/// Arrange: a bound panic-on-invoke port and a table of invalid (plan_params, expected_input_slots) pairs covering each expected AtRestReceiptSlot mapping.
/// Act: invoke call_at_rest_cipher for each table entry with a Fresh payload.
/// Assert: every entry returns whole expected AtRestCipherError (ValueRefusal, ReceiptFormRefusal { expected_slot }) with unconsumed wrappers recovered on Seal.
#[test]
fn expected_slots_acceptance_refusals_map_to_deterministic_receipt_slots() {
    // Arrange
    let guard_port = ScriptedTestPort::shared(|_, _| {
        panic!("port must not be called when canonical slot acceptance fails")
    });
    let deps = deps_for_port(AtRestCipherIdentifier::Aes256Gcm, guard_port);

    let cases: Vec<(AtRestCipherCallParams, AtRestReceiptSlot)> = vec![
        // ContextPurposeMismatch -> AssociatedDataContext
        (
            build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
                identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(AtRestCipherOperation::Seal),
                        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                        device_role: Some(Some(DeviceCustodyRole::Root)),
                        ..Default::default()
                    },
                )),
                expected_input_slots: Some(AtRestInputSlotForms::Seal(
                    build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
                        context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                        ..Default::default()
                    }),
                )),
            }),
            AtRestReceiptSlot::AssociatedDataContext,
        ),
        // MissingPairwiseSessionKeyForm -> PairwiseSessionKey
        (
            build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
                identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(AtRestCipherOperation::Seal),
                        purpose: Some(AtRestCustodyPurpose::PairwiseReaderSync),
                        key_binding_mode: Some(AtRestKeyBindingMode::PairwiseSessionDerived),
                        device_role: Some(Some(DeviceCustodyRole::Reader)),
                        ..Default::default()
                    },
                )),
                expected_input_slots: Some(AtRestInputSlotForms::Seal(
                    build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
                        context_form: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
                        pairwise_session_key_form: Some(None),
                        ..Default::default()
                    }),
                )),
            }),
            AtRestReceiptSlot::PairwiseSessionKey,
        ),
        // CiphertextContextMismatch on Open -> Ciphertext
        (
            build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
                identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(AtRestCipherOperation::Open),
                        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                        device_role: Some(Some(DeviceCustodyRole::Root)),
                        ..Default::default()
                    },
                )),
                expected_input_slots: Some(AtRestInputSlotForms::Open(
                    build_at_rest_open_input_slots(AtRestOpenInputSlotsOverrides {
                        context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootPq),
                        ..Default::default()
                    }),
                )),
            }),
            AtRestReceiptSlot::Ciphertext,
        ),
        // IncompatibleErasureReason on Erase -> ErasureReason
        (
            build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
                identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(AtRestCipherOperation::Erase),
                        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                        device_role: Some(Some(DeviceCustodyRole::Root)),
                        ..Default::default()
                    },
                )),
                expected_input_slots: Some(AtRestInputSlotForms::Erase(
                    build_at_rest_erase_input_slots(AtRestEraseInputSlotsOverrides {
                        erasure_reason: Some(AtRestErasureReason::Claimed),
                        ..Default::default()
                    }),
                )),
            }),
            AtRestReceiptSlot::ErasureReason,
        ),
        // MemoryOnly / Reader-forbidden HolderSeed on Seal -> PlaintextSubject
        (
            build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
                identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(AtRestCipherOperation::Seal),
                        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                        device_role: Some(Some(DeviceCustodyRole::Reader)),
                        ..Default::default()
                    },
                )),
                expected_input_slots: Some(AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                    plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
                        secret_form: SecretFormDescriptor::HolderSeed {
                            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                        },
                    },
                    context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
                    pairwise_session_key_form: None,
                })),
            }),
            AtRestReceiptSlot::PlaintextSubject,
        ),
    ];

    // Act & Assert
    for (params, expected_slot) in cases {
        let payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                    subject: Some(build_single_use_issuance_subject(0x8D)),
                    context: None,
                    pairwise_session_key: Some(None),
                })),
            )),
            ..Default::default()
        });
        let err = poll_ready(call_at_rest_cipher(&deps, params, payload))
            .expect_err("canonical acceptance must refuse invalid slots");
        let expected = AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: params.plan_params.operation,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
                    build_single_use_issuance_subject(0x8D),
                )),
            },
        });
        assert_eq!(err, expected);
        assert_eq!(
            err.into_unconsumed_input()
                .and_then(|rec| rec.into_parts().subject),
            Some(build_single_use_issuance_subject(0x8D))
        );
    }
} // expected_slots_acceptance_refusals_map_to_deterministic_receipt_slots
