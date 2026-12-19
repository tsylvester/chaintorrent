//! Unit tests for opaque member-source downcasting and pre-effect single-use wrapper recovery across [`super::IAtRestCipherPort`] dynamic dispatch.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor, AtRestCustodySubject,
    AtRestInputSlotForms, AtRestPlaintextFormDescriptor, AtRestRecoverableInputOverrides,
    AtRestSealInputSlotsOverrides, build_at_rest_associated_data_context,
    build_at_rest_recoverable_input, build_at_rest_seal_input_slots,
};
use crate::error::{
    AtRestCipherCause, AtRestCipherDisposition, AtRestCipherErrorConstructorParamsOverrides,
    AtRestCipherRefusalDetail, AtRestReceiptSlot, SampleAtRestMemberError,
    SampleAtRestMemberErrorOverrides, build_at_rest_cipher_error,
    build_sample_at_rest_member_error,
};

use super::test_port_harness::{HarnessAtRestPort, poll_ready};
use super::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayloadOverrides,
    AtRestCipherPortParamsOverrides, AtRestSealInputOverrides, IAtRestCipherPort,
    build_at_rest_cipher_payload, build_at_rest_cipher_port_params, build_at_rest_seal_input,
};

/// Covers: CR-07@v2, IW-05@v2, BRANCH-PORT-INTO-RECOVERABLE-INPUT
/// Contract: when a dyn-dispatched IAtRestCipherPort call refuses a zero ClockTimestamp, raises a PreEffectFailure with an opaque member error source, or encounters ResumeByKey without an active lease, the returned AtRestCipherError matches the whole expected outer error, downcasts its opaque member source by shared reference, and returns both the unconsumed single-use subject and Q17g pairwise_session_key intact by move.
/// Arrange: a HarnessAtRestPort configured to raise a PreEffectFailure SampleAtRestMemberError on Seal, paired with a PairwiseMlKem1024ReaderEvm stage carrying a single-use RecipientEnvelopeSecret subject ([0x44; 32]) and a 32-byte DerivedKeyMaterial pairwise_session_key ([0x88; 32]), plus a zero-call_started_at_unix_millis payload and a valid-timestamp ResumeByKey payload.
/// Act: invoke Seal, zero-timestamp ResumeByKey, and valid-timestamp ResumeByKey through &dyn IAtRestCipherPort, assert whole outer error equality on Seal, split out unconsumed inputs via split_unconsumed_input, and downcast the stripped error's opaque member source to SampleAtRestMemberError.
/// Assert: the outer AtRestCipherError equals the expected PreEffectFailure carrying both wrappers, the stripped error reports no remaining recoverable input and downcasts to the exact SampleAtRestMemberError, the extracted AtRestRecoverableInput equals the original single-use subject and pairwise_session_key in constant time, the zero-timestamp call returns whole expected ReceiptFormRefusal(ClockTimestamp) with zero recoverable input, and ResumeByKey returns whole expected LiveLeaseConflict with zero recoverable input.
#[test]
fn dyn_port_preserves_opaque_member_source_and_unconsumed_single_use_wrappers_on_pre_effect_refusals()
 {
    // Arrange
    let harness = HarnessAtRestPort::default();
    *harness
        .fail_next_seal_with_member_fault
        .lock()
        .expect("fault mutex unpoisoned") = true;
    let dyn_port: &dyn IAtRestCipherPort = &harness;

    let env_secret_form = SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: env_secret_form,
    };
    let key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let actual_subject = AtRestCustodySubject::SingleUseBuffer(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(env_secret_form),
                    secret_bytes: Some(vec![0x44_u8; AT_REST_AES_256_KEY_BYTES]),
                },
            ))),
        },
    ));
    let expected_subject_for_outer = AtRestCustodySubject::SingleUseBuffer(
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(env_secret_form),
                    secret_bytes: Some(vec![0x44_u8; AT_REST_AES_256_KEY_BYTES]),
                },
            ))),
        }),
    );
    let expected_subject_for_split = AtRestCustodySubject::SingleUseBuffer(
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(env_secret_form),
                    secret_bytes: Some(vec![0x44_u8; AT_REST_AES_256_KEY_BYTES]),
                },
            ))),
        }),
    );
    let session_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(key_form),
        secret_bytes: Some(vec![0x88_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let pairwise_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
            view: None,
        });
    let params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
            AtRestSealInputSlotsOverrides {
                plaintext_form: Some(AtRestPlaintextFormDescriptor::SingleUseBuffer {
                    single_use_form,
                }),
                context_form: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
                pairwise_session_key_form: Some(Some(key_form)),
            },
        ))),
    });
    let payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                subject: Some(actual_subject),
                context: Some(pairwise_ctx),
                pairwise_session_key: Some(Some(session_key.clone())),
            })),
        )),
        ..Default::default()
    });
    let expected_member_err = build_sample_at_rest_member_error(SampleAtRestMemberErrorOverrides {
        member_identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
        operation: Some(AtRestCipherOperation::Seal),
        offending_slot: Some(AtRestReceiptSlot::PlaintextSubject),
    });
    let expected_outer_err =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::PreEffectFailure),
            operation: Some(AtRestCipherOperation::Seal),
            cause: Some(AtRestCipherCause::MemberSource {
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: Box::new(expected_member_err),
            }),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(expected_subject_for_outer),
                    pairwise_session_key: Some(session_key.clone()),
                },
            ))),
        });

    // Act
    let err = poll_ready(dyn_port.invoke(params.clone(), payload))
        .expect_err("configured PreEffectFailure must return Err(AtRestCipherError)");
    assert_eq!(err, expected_outer_err);
    let split = err.split_unconsumed_input();
    let zero_clock_err = poll_ready(dyn_port.invoke(
        params.clone(),
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            call_started_at_unix_millis: Some(0),
            envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect_err("zero call_started_at_unix_millis refuses on ClockTimestamp");
    let resume_err = poll_ready(dyn_port.invoke(
        params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect_err("ResumeByKey without in-flight record returns LiveLeaseConflict");

    // Assert
    assert!(!split.error.has_recoverable_input());
    assert_eq!(
        split
            .error
            .downcast_member_source::<SampleAtRestMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(
        split.unconsumed_input,
        Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(expected_subject_for_split),
                pairwise_session_key: Some(session_key),
            }
        ))
    );
    assert_eq!(
        zero_clock_err,
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            operation: Some(AtRestCipherOperation::Seal),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::ClockTimestamp,
                },
            )),
            recoverable_input: Some(None),
        })
    );
    assert_eq!(
        resume_err,
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            operation: Some(AtRestCipherOperation::Seal),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::LiveLeaseConflict,
            )),
            recoverable_input: Some(None),
        })
    );
} // dyn_port_preserves_opaque_member_source_and_unconsumed_single_use_wrappers_on_pre_effect_refusals
