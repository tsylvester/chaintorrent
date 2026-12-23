//! Unit tests proving `ISignaturePort::verify` pre-decode receipt refusal, receipt-decode failure, and post-decode `S40` and signer-commitment provenance refusal for [`super`] (`CR-03@v2`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::pin::pin;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureStagePlanParamsInputOverrides, SignatureVerifyInputSlot,
    SigningKeyFormDescriptor, SigningKeyProduct, SigningMaterialSlot,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyFormDescriptor, VerifyingKeyViewOverrides,
    arb_malformed_digital_signature_product, build_digital_signature_product,
    build_digital_signature_receipt_params, build_signature_message_product,
    build_signature_stage_plan_params, build_verifying_key_product,
    build_verifying_key_receipt_params, build_verifying_key_view,
};
use signature_port::error::{
    SignatureError, SignatureErrorCause, SignatureErrorConstructorParamsOverrides,
    SignatureRefusalDetail, build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};
use tracing::Level;

use crate::declaration::{ML_DSA_87_KEY_USAGE_ISOLATION, ML_DSA_87_SCHEME_ID};
use crate::error::{
    MlDsa87Error, MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, build_ml_dsa_87_error,
};

use super::test::{
    CONCRETE_TELEMETRY_TARGET, assert_telemetry_secret_and_vendor_free, build_observed_concrete,
    poll_immediate,
};
use super::{
    ML_DSA_87_VERIFY_SPAN_NAME, build_ml_dsa_87_contract_keypair_fixtures,
    build_ml_dsa_87_signature_concrete,
};

fn assert_verify_member_refusal(
    case_name: &str,
    err: &SignatureError,
    expected_outer: &SignatureError,
    expected_member: &MlDsa87Error,
) {
    assert_eq!(err, expected_outer, "{case_name}");
    assert_eq!(
        err.downcast_member_source::<MlDsa87Error>(),
        Some(expected_member),
        "{case_name}"
    );
}

/// Covers: CR-03@v2, BRANCH-VERIFY-PRE-DECODE-RECEIPT-FORM-REFUSED@v2
/// Contract: verify refuses disallowed operation, verifying-key, message, and signature forms ahead of decode_receipt with zero entropy-port calls, maps each refusal to its exact Verify input slot, and emits secret-free warn events in ML_DSA_87_VERIFY_SPAN_NAME captured solely via telemetry_capture::capture::arm.
/// Arrange: concrete wired with an observed EntropyPortSubstitute, valid ML-DSA-87 key/message/signature, plus foreign Ed25519 verifying key, foreign Ed25519 signature, mismatched DidRfc9964EmptyContext message, and Sign-operation plan.
/// Act: arm telemetry_capture::capture::arm targeting CONCRETE_TELEMETRY_TARGET and invoke ISignaturePort::verify across all four refusal shapes.
/// Assert: each equals the whole expected outer SignatureError (ValueRefusal, Verify, has_unconsumed_signing_material() == false, exact expected_slot, stage_idempotency_key), makes zero entropy calls during verify, and records four ML_DSA_87_VERIFY_SPAN_NAME spans with four parent-linked secret-free warn events.
#[test]
fn verify_refuses_pre_decode_receipt_forms_with_exact_slot_mapping() {
    // Arrange
    let (substitute, concrete) = build_observed_concrete(None);
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides::default());
    let vk = seed_fixture.verifying_key.clone();
    let sig = poll_immediate(pin!(
        concrete.sign(
            build_signature_sign_params(SignatureSignParamsOverrides::default()),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                idempotency_key: None,
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::Persistent(
                        SigningKeyProduct::try_new(seed_fixture.signing_key_params.clone())
                            .expect("sk"),
                    )),
                    message: Some(msg.clone()),
                })),
            }),
        )
    ))
    .expect("fixture sign must succeed");
    let calls_before_verify = substitute.snapshot().expect("snapshot").total_call_count;

    let foreign_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::Ed25519),
        view: None,
    });
    let foreign_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(DigitalSignatureFormDescriptor::Ed25519),
        view: None,
    });
    let mismatched_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(SignatureMessageFormDescriptor::DidRfc9964EmptyContext),
            view: None,
        });
    let sign_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let pre_decode_cases = [
        (
            "BRANCH-VERIFY-PRE-DECODE-RECEIPT-FORM-REFUSED@v2:foreign-verifying-key",
            31_u8,
            None,
            foreign_vk,
            msg.clone(),
            sig.clone(),
            SignatureVerifyInputSlot::VerifyingKey,
        ),
        (
            "BRANCH-VERIFY-PRE-DECODE-RECEIPT-FORM-REFUSED@v2:foreign-digital-signature",
            32_u8,
            None,
            vk.clone(),
            msg.clone(),
            foreign_sig,
            SignatureVerifyInputSlot::DigitalSignature,
        ),
        (
            "BRANCH-VERIFY-PRE-DECODE-RECEIPT-FORM-REFUSED@v2:mismatched-message",
            33_u8,
            None,
            vk.clone(),
            mismatched_msg,
            sig.clone(),
            SignatureVerifyInputSlot::MessageTranscript,
        ),
        (
            "BRANCH-VERIFY-PRE-DECODE-RECEIPT-FORM-REFUSED@v2:sign-operation-plan",
            34_u8,
            Some(sign_plan),
            vk,
            msg,
            sig,
            SignatureVerifyInputSlot::VerifyingKey,
        ),
    ];

    // Act
    let capture_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![CONCRETE_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(16),
    }));
    let actual_errors: Vec<_> = pre_decode_cases
        .into_iter()
        .map(
            |(case_name, tag, plan_override, verifying_key, message, signature, expected_slot)| {
                let key =
                    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                        correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    });
                let err = poll_immediate(pin!(concrete.verify(
                    build_signature_verify_params(SignatureVerifyParamsOverrides {
                        plan_params: plan_override,
                    }),
                    build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                        idempotency_key: Some(key),
                        input: Some(build_signature_verify_input(
                            SignatureVerifyInputOverrides {
                                verifying_key: Some(verifying_key),
                                message: Some(message),
                                signature: Some(signature),
                            }
                        )),
                    }),
                )))
                .expect_err(case_name);
                (case_name, err, expected_slot, key)
            },
        )
        .collect();
    let captured = capture_guard.finish();

    // Assert
    assert_eq!(
        substitute.snapshot().expect("snapshot").total_call_count,
        calls_before_verify
    );
    for (case_name, err, expected_slot, key) in actual_errors {
        assert_eq!(
            err,
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                operation: Some(SignatureOperationKind::Verify),
                stage_idempotency_key: Some(Some(key)),
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::ReceiptFormRefusal {
                        expected_slot: expected_slot.into_input_slot(),
                    },
                )),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
            "{case_name}"
        );
        assert!(!err.has_unconsumed_signing_material(), "{case_name}");
    }
    assert_eq!(captured.spans.len(), 4);
    assert_eq!(captured.events.len(), 4);
    for (span, event) in captured.spans.iter().zip(captured.events.iter()) {
        assert_eq!(span.name, ML_DSA_87_VERIFY_SPAN_NAME);
        assert_eq!(span.level, Level::INFO);
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
        assert_eq!(span.field("member_id"), Some("ml_dsa_87"));
        assert_eq!(span.field("operation"), Some("verify"));
        assert_eq!(event.level, Level::WARN);
        assert_eq!(event.parent_span_id, Some(span.id));
        assert_eq!(event.field("outcome"), Some("err"));
        assert_eq!(event.field("disposition"), Some("value_refusal"));
        assert_eq!(event.field("refusal_detail"), Some("receipt_form_refusal"));
    }
    assert_telemetry_secret_and_vendor_free(&captured, &[]);
} // verify_refuses_pre_decode_receipt_forms_with_exact_slot_mapping

/// Covers: CR-03@v2, BRANCH-VERIFY-RECEIPT-DECODE-FAILED
/// Contract: verify wraps malformed signature, verifying-key, or message receipt decode failures intact inside MlDsa87ErrorReason::SignatureDeclaration as ValueRefusal.
/// Arrange: concrete, valid ML-DSA-87 verifying key and message, and a corrupted DigitalSignatureProduct under accepted DigitalSignatureFormDescriptor::MlDsa87.
/// Act: invoke ISignaturePort::verify.
/// Assert: equals the whole expected outer SignatureError (ValueRefusal, stage_idempotency_key) and downcasts to the whole expected MlDsa87Error wrapping the exact SignatureDeclarationError.
#[test]
fn verify_wraps_corrupt_receipt_decode_failure() {
    // Arrange
    let concrete = build_ml_dsa_87_signature_concrete(Default::default());
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x43_u8; 32]),
    );
    let corrupt_sig =
        arb_malformed_digital_signature_product(DigitalSignatureFormDescriptor::MlDsa87)
            .new_tree(&mut runner)
            .expect("malformed signature tree")
            .current();
    let expected_decl_err = corrupt_sig
        .decode_receipt(build_digital_signature_receipt_params(Default::default()))
        .expect_err("corrupt signature must fail receipt decode");

    let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SignatureDeclaration(
            expected_decl_err.clone(),
        )),
    });
    let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
        operation: Some(SignatureOperationKind::Verify),
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::SignatureDeclaration(expected_decl_err)),
            }),
        ))),
        ..Default::default()
    });

    // Act
    let err = poll_immediate(pin!(concrete.verify(
        build_signature_verify_params(Default::default()),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            idempotency_key: None,
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: None,
                    message: None,
                    signature: Some(corrupt_sig),
                },
            )),
        }),
    )))
    .expect_err("corrupt signature receipt must fail decode");

    // Assert
    assert_verify_member_refusal(
        "corrupt signature receipt must fail decode",
        &err,
        &expected_outer,
        &expected_member,
    );
} // verify_wraps_corrupt_receipt_decode_failure

/// Covers: CR-03@v2, BRANCH-VERIFY-POST-DECODE-PROVENANCE-REFUSED
/// Contract: verify refuses S40 disallowed_component_commitments exclusions and cross-slot signer_key_commitment != key_commitment mismatches ahead of cryptographic verification via post-decode accept_signature_forms.
/// Arrange: valid ML-DSA-87 keypair and signature, plus an S40-excluded Verify plan and a verifying key carrying a mismatched key_commitment.
/// Act: invoke ISignaturePort::verify under both provenance violations.
/// Assert: both equal their whole expected outer SignatureError (ValueRefusal) and downcast to the whole expected MlDsa87Error carrying CompositeComponentKeyReuseForbidden and ProvenanceSignerCommitmentMismatch respectively.
#[test]
fn verify_refuses_s40_exclusion_and_signer_commitment_mismatch_post_decode() {
    // Arrange
    let concrete = build_ml_dsa_87_signature_concrete(Default::default());
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let msg = build_signature_message_product(Default::default());
    let vk = seed_fixture.verifying_key.clone();
    let sig = poll_immediate(pin!(
        concrete.sign(
            build_signature_sign_params(SignatureSignParamsOverrides::default()),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                idempotency_key: None,
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::Persistent(
                        SigningKeyProduct::try_new(seed_fixture.signing_key_params.clone())
                            .expect("sk"),
                    )),
                    message: Some(msg.clone()),
                })),
            }),
        )
    ))
    .expect("fixture sign must succeed");
    let vk_view = vk
        .decode_receipt(build_verifying_key_receipt_params(Default::default()))
        .expect("decode vk");
    let excluded_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        disallowed_component_commitments: Some(BTreeSet::from([vk_view.key_commitment])),
        ..Default::default()
    });
    let mismatched_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::MlDsa87),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            key_commitment: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
            public_key_bytes: Some(vk_view.public_key_bytes),
            ..Default::default()
        })),
    });
    let provenance_cases = [
        (
            "BRANCH-VERIFY-POST-DECODE-PROVENANCE-REFUSED:s40-excluded-commitment",
            36_u8,
            Some(excluded_plan),
            vk,
            SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                scheme_id: ML_DSA_87_SCHEME_ID,
                isolation: ML_DSA_87_KEY_USAGE_ISOLATION,
            },
        ),
        (
            "BRANCH-VERIFY-POST-DECODE-PROVENANCE-REFUSED:signer-commitment-mismatch",
            37_u8,
            None,
            mismatched_vk,
            SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            },
        ),
    ];

    for (case_name, tag, plan_override, verifying_key, expected_refusal) in provenance_cases {
        let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        });
        let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::SignatureAcceptance(expected_refusal)),
        });
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(MlDsa87ErrorReason::SignatureAcceptance(expected_refusal)),
                }),
            ))),
            ..Default::default()
        });

        // Act
        let err = poll_immediate(pin!(concrete.verify(
            build_signature_verify_params(SignatureVerifyParamsOverrides {
                plan_params: plan_override,
            }),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                idempotency_key: Some(key),
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(verifying_key),
                        message: Some(msg.clone()),
                        signature: Some(sig.clone()),
                    },
                )),
            }),
        )))
        .expect_err(case_name);

        // Assert
        assert_verify_member_refusal(case_name, &err, &expected_outer, &expected_member);
    }
} // verify_refuses_s40_exclusion_and_signer_commitment_mismatch_post_decode
