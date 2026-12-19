//! Unit tests for [`super`] boundary request and response structs, form-descriptor-only [`Debug`], constant-time test equality, builder slot alignment, and upstream product/role invariants.

use std::collections::HashSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestCipherPlanParamsOverrides,
    AtRestCipherSuiteIdentifier, AtRestCiphertextConstructorParamsOverrides,
    AtRestCiphertextFormDescriptor, AtRestContextConstructorParamsOverrides,
    AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestCustodySubject, AtRestErasureReason,
    AtRestInputSlotForms, AtRestKeyBindingMode, AtRestPlaintextFormDescriptor,
    AtRestSealInputSlots, AtRestSealInputSlotsOverrides, DeviceCustodyRole,
    build_at_rest_associated_data_context, build_at_rest_cipher_plan_params,
    build_at_rest_ciphertext_product, build_at_rest_open_input_slots,
    build_at_rest_seal_input_slots,
};

use super::{
    AtRestCipherCallFuture, AtRestCipherCallReturn, AtRestCipherInput,
    AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestCipherPayloadOverrides, AtRestCipherPortParams, AtRestCipherPortParamsOverrides,
    AtRestEraseInput, AtRestEraseInputOverrides, AtRestEraseOutput, AtRestEraseOutputOverrides,
    AtRestOpenInput, AtRestOpenInputOverrides, AtRestOpenOutput, AtRestOpenOutputOverrides,
    AtRestSealInput, AtRestSealInputOverrides, AtRestSealOutput, AtRestSealOutputOverrides,
    IAtRestCipherPort, build_at_rest_cipher_payload, build_at_rest_cipher_port_params,
    build_at_rest_erase_input, build_at_rest_erase_output, build_at_rest_open_input,
    build_at_rest_open_output, build_at_rest_seal_input, build_at_rest_seal_output,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

const fn assert_send_static<T: Send + 'static>() {}

/// Covers: CR-07@v2, BRANCH-PORT-DEBUG-AND-TEST-CONSTANT-TIME-EQ
/// Contract: every boundary request, envelope, payload, and output type in port satisfies Send + Sync + 'static (and Send + 'static for AtRestCipherCallFuture) and renders closed form descriptors and clock-port timestamps alone in Debug with zero raw secret or ciphertext payload bytes.
/// Arrange: sentinel 32-byte secret buffers ([0x7E; 32] and [0x9D; 32]) wrapped inside AtRestSealInput, AtRestOpenInput, AtRestOpenOutput, AtRestCipherInput, AtRestCipherInvocationEnvelope (Fresh and ResumeByKey), AtRestCipherPayload, and AtRestCipherOutput.
/// Act: verify Send/Sync/'static bounds and format every boundary value through std::fmt::Debug.
/// Assert: every formatted Debug output names its closed form descriptor, clock-port timestamps, or ResumeByKey variant and omits both decimal and lowercase/uppercase hex representations of the sentinel secret bytes and raw product encoding vectors.
#[test]
fn boundary_requests_envelopes_and_outputs_format_descriptors_without_secret_bytes() {
    // Arrange
    assert_send_sync_static::<AtRestSealInput>();
    assert_send_sync_static::<AtRestOpenInput>();
    assert_send_sync_static::<AtRestEraseInput>();
    assert_send_sync_static::<AtRestCipherInput>();
    assert_send_sync_static::<AtRestCipherInvocationEnvelope>();
    assert_send_sync_static::<AtRestCipherPortParams>();
    assert_send_sync_static::<AtRestCipherPayload>();
    assert_send_sync_static::<AtRestSealOutput>();
    assert_send_sync_static::<AtRestOpenOutput>();
    assert_send_sync_static::<AtRestEraseOutput>();
    assert_send_sync_static::<AtRestCipherOutput>();
    assert_send_sync_static::<AtRestCipherCallReturn>();
    assert_send_sync_static::<Box<dyn IAtRestCipherPort>>();
    assert_send_static::<AtRestCipherCallFuture<'static>>();

    let pairwise_context =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
            view: None,
        });
    let subject_secret_form = SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let single_use_subject = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: subject_secret_form,
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(subject_secret_form),
                secret_bytes: Some(vec![0x7E_u8; AT_REST_AES_256_KEY_BYTES]),
            },
        ))),
    });
    let session_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x9D_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let seal_input = build_at_rest_seal_input(AtRestSealInputOverrides {
        subject: Some(AtRestCustodySubject::SingleUseBuffer(single_use_subject)),
        context: Some(pairwise_context.clone()),
        pairwise_session_key: Some(Some(session_key.clone())),
    });
    let open_input = build_at_rest_open_input(AtRestOpenInputOverrides {
        context: Some(pairwise_context),
        pairwise_session_key: Some(Some(session_key)),
        ..Default::default()
    });
    let erase_input = build_at_rest_erase_input(AtRestEraseInputOverrides::default());
    let open_output = build_at_rest_open_output(AtRestOpenOutputOverrides {
        subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(subject_secret_form),
                secret_bytes: Some(vec![0x7E_u8; AT_REST_AES_256_KEY_BYTES]),
            },
        ))),
        completed_at_unix_millis: None,
    });
    let seal_output = build_at_rest_seal_output(AtRestSealOutputOverrides::default());
    let erase_output = build_at_rest_erase_output(AtRestEraseOutputOverrides::default());

    // Act
    let seal_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(seal_input),
        )),
        ..Default::default()
    });
    let open_envelope = AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(open_input));
    let erase_envelope =
        AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(erase_input));
    let resume_envelope = AtRestCipherInvocationEnvelope::ResumeByKey;
    let cipher_outputs = [
        AtRestCipherOutput::SealedCiphertext(seal_output),
        AtRestCipherOutput::OpenedPlaintext(open_output),
        AtRestCipherOutput::ErasureConfirmed(erase_output),
    ];

    let rendered_seal_payload = format!("{seal_payload:?}");
    let rendered_open_envelope = format!("{open_envelope:?}");
    let rendered_erase_envelope = format!("{erase_envelope:?}");
    let rendered_resume = format!("{resume_envelope:?}");
    let rendered_outputs: Vec<String> = cipher_outputs
        .iter()
        .map(|out| format!("{out:?}"))
        .collect();

    // Assert
    assert_eq!(rendered_resume, "ResumeByKey");
    assert!(rendered_seal_payload.contains("RecipientEnvelopeSecret"));
    assert!(rendered_seal_payload.contains("DerivedKeyMaterial"));
    assert!(rendered_seal_payload.contains("1700000000500"));
    assert!(rendered_open_envelope.contains("PairwiseMlKem1024ReaderEvm"));
    assert!(rendered_erase_envelope.contains("DeviceRevoked"));
    assert!(rendered_outputs[0].contains("SealedCiphertext"));
    assert!(rendered_outputs[0].contains("HolderKeyringBlob"));
    assert!(rendered_outputs[0].contains("1700000001000"));
    assert!(rendered_outputs[1].contains("OpenedPlaintext"));
    assert!(rendered_outputs[1].contains("RecipientEnvelopeSecret"));
    assert!(rendered_outputs[1].contains("1700000001000"));
    assert!(rendered_outputs[2].contains("ErasureConfirmed"));
    assert!(rendered_outputs[2].contains("Aes256Gcm96Nonce128Tag"));
    assert!(rendered_outputs[2].contains("1700000001000"));
    for diagnostic in [
        rendered_seal_payload.as_str(),
        rendered_open_envelope.as_str(),
        rendered_erase_envelope.as_str(),
        rendered_outputs[0].as_str(),
        rendered_outputs[1].as_str(),
        rendered_outputs[2].as_str(),
    ] {
        assert!(!diagnostic.contains("126, 126"));
        assert!(!diagnostic.contains("157, 157"));
        assert!(!diagnostic.contains("7e7e"));
        assert!(!diagnostic.contains("7E7E"));
        assert!(!diagnostic.contains("9d9d"));
        assert!(!diagnostic.contains("9D9D"));
        assert!(!diagnostic.contains("encoding:"));
    }
} // boundary_requests_envelopes_and_outputs_format_descriptors_without_secret_bytes

/// Covers: CR-07@v2, IW-05@v2, BRANCH-PORT-DEBUG-AND-TEST-CONSTANT-TIME-EQ
/// Contract: AtRestOpenInput::clone allocates an independent zeroizing SecretWrapper buffer equal under test-configuration constant-time PartialEq, and PartialEq across AtRestSealInput, AtRestOpenInput, AtRestOpenOutput, AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload, and AtRestCipherOutput discriminates single-byte secret variations, clock-port timestamp differences, and cross-variant mismatches.
/// Arrange: PairwiseReaderSync AtRestOpenInput and AtRestSealInput instances with 32-byte session keys ([0x31; 32] vs [0x32; 32] vs None), differing contexts and ciphertexts, and Seal/Open/Erase/ResumeByKey/Output variants.
/// Act: clone AtRestOpenInput, drop the original after comparing, and evaluate PartialEq across matching instances and every single-field or cross-variant counterfactual.
/// Assert: cloned AtRestOpenInput equals the original and survives original drop, matching Seal/OpenOutput/Envelope/Payload/Output pairs compare equal, and every single-byte secret, absent-key, context, ciphertext, idempotency-key, clock-port timestamp, or cross-variant counterfactual compares unequal.
#[test]
fn open_input_clone_and_test_equality_discriminate_secret_and_variant_differences() {
    // Arrange
    let pairwise_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
            view: None,
        });
    let alternate_pairwise_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderEvm),
            view: None,
        });
    let key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let key_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(key_form),
        secret_bytes: Some(vec![0x31_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let key_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(key_form),
        secret_bytes: Some(vec![0x32_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let open_primary = build_at_rest_open_input(AtRestOpenInputOverrides {
        context: Some(pairwise_ctx.clone()),
        pairwise_session_key: Some(Some(key_a.clone())),
        ..Default::default()
    });
    let open_diff_key = build_at_rest_open_input(AtRestOpenInputOverrides {
        ciphertext: Some(open_primary.ciphertext.clone()),
        context: Some(pairwise_ctx.clone()),
        pairwise_session_key: Some(Some(key_b.clone())),
    });
    let open_missing_key = build_at_rest_open_input(AtRestOpenInputOverrides {
        ciphertext: Some(open_primary.ciphertext.clone()),
        context: Some(pairwise_ctx.clone()),
        pairwise_session_key: Some(None),
    });
    let open_diff_ctx = build_at_rest_open_input(AtRestOpenInputOverrides {
        ciphertext: Some(open_primary.ciphertext.clone()),
        context: Some(alternate_pairwise_ctx),
        pairwise_session_key: Some(Some(key_a.clone())),
    });
    let alternate_ct =
        build_at_rest_ciphertext_product(AtRestCiphertextConstructorParamsOverrides::default());
    let open_diff_ct = build_at_rest_open_input(AtRestOpenInputOverrides {
        ciphertext: Some(alternate_ct),
        context: Some(pairwise_ctx.clone()),
        pairwise_session_key: Some(Some(key_a.clone())),
    });

    let seal_a1 = build_at_rest_seal_input(AtRestSealInputOverrides {
        context: Some(pairwise_ctx.clone()),
        pairwise_session_key: Some(Some(key_a.clone())),
        ..Default::default()
    });
    let seal_a2 = build_at_rest_seal_input(AtRestSealInputOverrides {
        context: Some(pairwise_ctx.clone()),
        pairwise_session_key: Some(Some(key_a.clone())),
        ..Default::default()
    });
    let seal_b = build_at_rest_seal_input(AtRestSealInputOverrides {
        context: Some(pairwise_ctx),
        pairwise_session_key: Some(Some(key_b.clone())),
        ..Default::default()
    });

    // Act
    let open_cloned = open_primary.clone();
    assert_eq!(open_cloned, open_primary);
    drop(open_primary);

    let key_primary = build_stage_idempotency_key(Default::default());
    let key_alternate =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_000_001),
            ..Default::default()
        });
    let payload_resume_a = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        idempotency_key: Some(key_primary),
        call_started_at_unix_millis: None,
        envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
    });
    let payload_resume_b = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        idempotency_key: Some(key_primary),
        call_started_at_unix_millis: None,
        envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
    });
    let payload_diff_started_at = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        idempotency_key: Some(key_primary),
        call_started_at_unix_millis: Some(1_700_000_009_999),
        envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
    });
    let payload_diff_idempotency_key = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        idempotency_key: Some(key_alternate),
        call_started_at_unix_millis: None,
        envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
    });
    let payload_fresh_erase = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        idempotency_key: Some(key_primary),
        call_started_at_unix_millis: None,
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Erase(build_at_rest_erase_input(
                AtRestEraseInputOverrides::default(),
            )),
        )),
    });

    let out_open_1 =
        AtRestCipherOutput::OpenedPlaintext(build_at_rest_open_output(AtRestOpenOutputOverrides {
            subject: Some(AtRestCustodySubject::SecretBuffer(key_a.clone())),
            completed_at_unix_millis: None,
        }));
    let out_open_2 =
        AtRestCipherOutput::OpenedPlaintext(build_at_rest_open_output(AtRestOpenOutputOverrides {
            subject: Some(AtRestCustodySubject::SecretBuffer(key_a.clone())),
            completed_at_unix_millis: None,
        }));
    let out_open_diff_completed_at =
        AtRestCipherOutput::OpenedPlaintext(build_at_rest_open_output(AtRestOpenOutputOverrides {
            subject: Some(AtRestCustodySubject::SecretBuffer(key_a)),
            completed_at_unix_millis: Some(1_700_000_009_999),
        }));
    let out_open_diff_secret =
        AtRestCipherOutput::OpenedPlaintext(build_at_rest_open_output(AtRestOpenOutputOverrides {
            subject: Some(AtRestCustodySubject::SecretBuffer(key_b)),
            completed_at_unix_millis: None,
        }));
    let out_erase = AtRestCipherOutput::ErasureConfirmed(build_at_rest_erase_output(
        AtRestEraseOutputOverrides::default(),
    ));

    // Assert
    assert_ne!(open_cloned, open_diff_key);
    assert_ne!(open_cloned, open_missing_key);
    assert_ne!(open_cloned, open_diff_ctx);
    assert_ne!(open_cloned, open_diff_ct);
    assert_eq!(seal_a1, seal_a2);
    assert_ne!(seal_a1, seal_b);
    assert_ne!(
        AtRestCipherInput::Seal(seal_a1),
        AtRestCipherInput::Open(open_cloned)
    );
    assert_eq!(payload_resume_a, payload_resume_b);
    assert_ne!(payload_resume_a, payload_diff_started_at);
    assert_ne!(payload_resume_a, payload_diff_idempotency_key);
    assert_ne!(payload_resume_a, payload_fresh_erase);
    assert_eq!(out_open_1, out_open_2);
    assert_ne!(out_open_1, out_open_diff_completed_at);
    assert_ne!(out_open_1, out_open_diff_secret);
    assert_ne!(out_open_1, out_erase);
} // open_input_clone_and_test_equality_discriminate_secret_and_variant_differences

/// Covers: CR-07@v2, IW-05@v2
/// Contract: secret-free AtRestEraseInput, AtRestSealOutput, and AtRestEraseOutput satisfy structural Clone/Eq/Hash across all erasure reasons and multi-use vs single-use commit receipts, while build_at_rest_cipher_port_params aligns plan_params and expected_input_slots bidirectionally across Seal, Open, and Erase.
/// Arrange: AtRestEraseInput across all five AtRestErasureReason variants, multi-use HolderKeyring vs single-use InFlightLease AtRestSealOutput, AtRestEraseOutput, and AtRestCipherPortParams overrides across Reader HolderKeyring, InFlightLease, SettledOutcomeSlot, and PairwiseReaderSync.
/// Act: insert secret-free structs with duplicates into HashSet and build AtRestCipherPortParams from plan_params-only and expected_input_slots-only overrides.
/// Assert: HashSet retains exactly five distinct AtRestEraseInput reasons and two distinct AtRestSealOutput multiplicity records, single-use AtRestSealOutput carries DurableStoreCustody receipt while multi-use carries None, and port params align operation, purpose, device_role, and slot forms.
#[test]
fn erase_input_seal_output_erase_output_and_port_params_preserve_structural_equality_and_alignment()
{
    // Arrange
    let reasons = [
        AtRestErasureReason::Claimed,
        AtRestErasureReason::LeaseExpired,
        AtRestErasureReason::DeviceRevoked,
        AtRestErasureReason::UpgradeRetired,
        AtRestErasureReason::CompensationPurged,
    ];
    let lease_ct_form = AtRestCiphertextFormDescriptor::InFlightLeaseRecord {
        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
        plaintext_form: AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
            deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    };
    let lease_ciphertext =
        build_at_rest_ciphertext_product(AtRestCiphertextConstructorParamsOverrides {
            form_descriptor: Some(lease_ct_form),
            view: None,
        });

    // Act
    let mut erase_set = HashSet::new();
    for reason in reasons {
        let item = build_at_rest_erase_input(AtRestEraseInputOverrides {
            erasure_reason: Some(reason),
            ..Default::default()
        });
        assert!(erase_set.insert(item.clone()));
        assert!(!erase_set.insert(item));
    }

    let multi_use_seal_out = build_at_rest_seal_output(AtRestSealOutputOverrides::default());
    let single_use_seal_out = build_at_rest_seal_output(AtRestSealOutputOverrides {
        ciphertext: Some(lease_ciphertext),
        single_use_commit_receipt: None,
        completed_at_unix_millis: None,
    });
    let mut seal_out_set = HashSet::new();
    assert!(seal_out_set.insert(multi_use_seal_out.clone()));
    assert!(!seal_out_set.insert(multi_use_seal_out.clone()));
    assert!(seal_out_set.insert(single_use_seal_out.clone()));

    let mut erase_out_set = HashSet::new();
    let erase_out = build_at_rest_erase_output(AtRestEraseOutputOverrides::default());
    assert!(erase_out_set.insert(erase_out.clone()));
    assert!(!erase_out_set.insert(erase_out));

    let reader_erase_plan = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(AtRestCipherOperation::Erase),
        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
        device_role: Some(Some(DeviceCustodyRole::Reader)),
        ..Default::default()
    });
    let params_from_plan = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: Some(reader_erase_plan),
        expected_input_slots: None,
    });
    let open_slots = AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
        crate::declaration::AtRestOpenInputSlotsOverrides {
            ciphertext_form: Some(lease_ct_form),
            context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
            pairwise_session_key_form: None,
        },
    ));
    let params_from_slots = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(open_slots),
    });
    let settled_seal_plan = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        purpose: Some(AtRestCustodyPurpose::SettledOutcomeSlot),
        device_role: Some(None),
        ..Default::default()
    });
    let params_from_settled_plan =
        build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
            plan_params: Some(settled_seal_plan),
            expected_input_slots: None,
        });
    let pairwise_seal_slots = AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
        AtRestSealInputSlotsOverrides {
            context_form: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
            ..Default::default()
        },
    ));
    let params_from_pairwise_slots =
        build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
            plan_params: None,
            expected_input_slots: Some(pairwise_seal_slots),
        });

    // Assert
    assert_eq!(erase_set.len(), 5);
    assert_eq!(seal_out_set.len(), 2);
    assert_eq!(erase_out_set.len(), 1);
    assert_eq!(multi_use_seal_out.single_use_commit_receipt, None);
    let receipt = single_use_seal_out
        .single_use_commit_receipt
        .expect("single-use ciphertext defaults to Some(SingleUseCommitReceipt)");
    assert_eq!(
        receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(
        params_from_plan.expected_input_slots,
        AtRestInputSlotForms::Erase(crate::declaration::build_at_rest_erase_input_slots(
            crate::declaration::AtRestEraseInputSlotsOverrides {
                ciphertext_form: Some(AtRestCiphertextFormDescriptor::HolderKeyringBlob {
                    suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                    context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
                    plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
                        secret_form: SecretFormDescriptor::WrappingKey {
                            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                        },
                    },
                }),
                context_form: Some(AtRestContextFormDescriptor::HolderKeyringReaderEvm),
                erasure_reason: None,
            },
        ))
    );
    assert_eq!(
        params_from_slots.plan_params.operation,
        AtRestCipherOperation::Open
    );
    assert_eq!(
        params_from_slots.plan_params.purpose,
        AtRestCustodyPurpose::InFlightLease
    );
    assert_eq!(params_from_slots.plan_params.device_role, None);
    assert_eq!(
        params_from_settled_plan.expected_input_slots,
        AtRestInputSlotForms::Seal(AtRestSealInputSlots {
            plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                },
            },
            context_form: AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
            pairwise_session_key_form: None,
        })
    );
    assert_eq!(
        params_from_pairwise_slots.plan_params.operation,
        AtRestCipherOperation::Seal
    );
    assert_eq!(
        params_from_pairwise_slots.plan_params.purpose,
        AtRestCustodyPurpose::PairwiseReaderSync
    );
    assert_eq!(
        params_from_pairwise_slots.plan_params.key_binding_mode,
        AtRestKeyBindingMode::PairwiseSessionDerived
    );
    assert_eq!(
        params_from_pairwise_slots.plan_params.device_role,
        Some(DeviceCustodyRole::Reader)
    );
} // erase_input_seal_output_erase_output_and_port_params_preserve_structural_equality_and_alignment
