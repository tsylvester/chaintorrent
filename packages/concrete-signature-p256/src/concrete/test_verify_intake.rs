//! Intake `ISignaturePort::verify` refusal tests for [`super`] covering pre-decode acceptance
//! refusals across all three input slots, verifying-key/message/signature receipt-decode
//! refusals, narrowed stage context bounds, excluded key commitments, cross-slot commitment and
//! layer/context mismatches, and secret-free `WARN` telemetry (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    DigitalSignatureReceiptParamsOverrides, DigitalSignatureViewOverrides,
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureContextPolicy, SignatureInputSlot,
    SignatureLayerRole, SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageReceiptParamsOverrides, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureStagePlanParamsInputOverrides, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyFormDescriptor, VerifyingKeyReceiptParamsOverrides, VerifyingKeyViewOverrides,
    arb_malformed_digital_signature_product, arb_malformed_signature_message_product,
    arb_malformed_verifying_key_product, build_digital_signature_product,
    build_digital_signature_receipt_params, build_digital_signature_view,
    build_signature_byte_width_bounds, build_signature_message_product,
    build_signature_message_receipt_params, build_signature_message_view,
    build_signature_stage_plan_params, build_verifying_key_product,
    build_verifying_key_receipt_params, build_verifying_key_view,
};
use signature_port::error::{
    SignatureDisposition, SignatureErrorCause, SignatureErrorConstructorParamsOverrides,
    SignatureRefusalDetail, build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};

use crate::declaration::{
    P256_MEMBER_IDENTIFIER, P256_SCHEME_ID, P256_SIGNATURE_FORM, P256_VERIFYING_KEY_FORM,
};
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorKind, P256ErrorParamsOverrides,
    P256VerifyDeclarationStage, P256VerifyErrorReason, build_p256_error,
};

use super::test::{CONCRETE_TELEMETRY_TARGET, P256TestKeypair, draw_first, poll_ready};
use super::{P256SignatureConcreteParamsOverrides, build_p256_signature_concrete};

/// Covers: CR-03, IW-07, LC-13, LC08, BRANCH-VERIFY-REFUSE-UNACCEPTED-FORM
/// Contract: pre-decode accept_signature_forms refuses wrong operation, wrong verifying-key form, wrong signature form, and disallowed layer role ahead of decode_receipt, mapping each to ReceiptFormRefusal { expected_slot } and emitting WARN telemetry.
/// Arrange: built P256SignatureConcrete and four unaccepted Verify payloads spanning Sign plan, Ed25519 verifying key, Ed25519 signature, and HandshakeAndContent message/plan.
/// Act: invoke ISignaturePort::verify under telemetry capture for each case.
/// Assert: every call equals expected whole SignatureError (ValueRefusal, ReceiptFormRefusal { expected_slot }, stage_idempotency_key, no unconsumed signing material), has member_source() == None, and emits one WARN event carrying disposition == "value_refusal", reason_kind == "signature_acceptance", and expected_slot.
#[test]
fn verify_refuses_unaccepted_forms_across_all_three_input_slots() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let valid_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: None,
    });
    let valid_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let valid_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNATURE_FORM),
        view: Some(build_digital_signature_view(
            DigitalSignatureViewOverrides {
                scheme_id: Some(P256_SCHEME_ID),
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                ..DigitalSignatureViewOverrides::default()
            },
        )),
    });
    let valid_verify_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            layer_role: Some(form.layer_role()),
            context_policy: Some(form.context_policy()),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let wrong_op_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let ed_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::Ed25519),
        view: None,
    });
    let ed_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(DigitalSignatureFormDescriptor::Ed25519),
        view: None,
    });
    let handshake_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            layer_role: Some(SignatureLayerRole::HandshakeAndContent),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let handshake_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(
                SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            ),
            view: None,
        });

    let cases = [
        (
            "wrong_operation",
            wrong_op_plan,
            valid_vk.clone(),
            valid_msg.clone(),
            valid_sig.clone(),
            SignatureInputSlot::VerifyingKey,
        ),
        (
            "foreign_verifying_key",
            valid_verify_plan.clone(),
            ed_vk,
            valid_msg.clone(),
            valid_sig.clone(),
            SignatureInputSlot::VerifyingKey,
        ),
        (
            "foreign_signature_form",
            valid_verify_plan,
            valid_vk.clone(),
            valid_msg,
            ed_sig,
            SignatureInputSlot::DigitalSignature,
        ),
        (
            "disallowed_handshake_layer",
            handshake_plan,
            valid_vk,
            handshake_msg,
            valid_sig,
            SignatureInputSlot::MessageTranscript,
        ),
    ];

    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    for (label, plan, vk, m, s, expected_slot) in cases {
        // Act
        let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
            targets: Some(vec![String::from(CONCRETE_TELEMETRY_TARGET)]),
            max_records: Some(32),
        }));
        let outcome = poll_ready(port.verify(
            build_signature_verify_params(SignatureVerifyParamsOverrides {
                plan_params: Some(plan),
            }),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                idempotency_key: Some(stage_key),
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(vk),
                        message: Some(m),
                        signature: Some(s),
                    },
                )),
            }),
        ));
        let telemetry = guard.finish();

        // Assert
        let Err(err) = outcome else {
            unreachable!("{label} must fail pre-decode acceptance");
        };
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            member_identifier: Some(P256_MEMBER_IDENTIFIER),
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(stage_key)),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReceiptFormRefusal { expected_slot },
            )),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        assert_eq!(err, expected_outer, "{label}");
        assert!(err.member_source().is_none(), "{label}");
        assert!(!err.has_unconsumed_signing_material(), "{label}");
        assert_eq!(telemetry.events.len(), 1, "{label}");
        let event = &telemetry.events[0];
        assert_eq!(event.level, tracing::Level::WARN, "{label}");
        assert_eq!(
            event.field("disposition"),
            Some(SignatureDisposition::ValueRefusal.name()),
            "{label}",
        );
        assert_eq!(
            event.field("reason_kind"),
            Some(P256ErrorKind::SignatureAcceptance.name()),
            "{label}",
        );
        assert_eq!(
            event.field("expected_slot"),
            Some(expected_slot.name()),
            "{label}",
        );
    }
} // verify_refuses_unaccepted_forms_across_all_three_input_slots

/// Covers: CR-03, LC08, BRANCH-VERIFY-REFUSE-VERIFYING-KEY-RECEIPT-DECODE, BRANCH-VERIFY-REFUSE-MESSAGE-RECEIPT-DECODE, BRANCH-VERIFY-REFUSE-DIGITAL-SIGNATURE-RECEIPT-DECODE
/// Contract: malformed verifying-key, message, and digital-signature receipts fail closed in exact decode order with their corresponding P256VerifyDeclarationStage variants.
/// Arrange: valid P-256 verify tuple alongside deterministic malformed VerifyingKeyProduct, SignatureMessageProduct, and DigitalSignatureProduct samples.
/// Act: invoke ISignaturePort::verify replacing each slot with its malformed sample in turn.
/// Assert: each refusal equals expected whole SignatureError carrying downcastable whole P256Error with VerifyingKeyReceiptDecode, MessageReceiptDecode, or DigitalSignatureReceiptDecode and exact matching source.
#[test]
fn verify_refuses_malformed_verifying_key_message_and_signature_receipts() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let valid_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: None,
    });
    let valid_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let valid_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNATURE_FORM),
        view: Some(build_digital_signature_view(
            DigitalSignatureViewOverrides {
                scheme_id: Some(P256_SCHEME_ID),
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                ..DigitalSignatureViewOverrides::default()
            },
        )),
    });
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let bad_vk = draw_first(
        arb_malformed_verifying_key_product(P256_VERIFYING_KEY_FORM),
        0x82,
    );
    let bad_msg = draw_first(arb_malformed_signature_message_product(form), 0x83);
    let bad_sig = draw_first(
        arb_malformed_digital_signature_product(P256_SIGNATURE_FORM),
        0x84,
    );
    let Err(vk_source) = bad_vk.decode_receipt(build_verifying_key_receipt_params(
        VerifyingKeyReceiptParamsOverrides {
            accepted_form: Some(P256_VERIFYING_KEY_FORM),
        },
    )) else {
        unreachable!("malformed verifying key must fail decode_receipt");
    };
    let Err(msg_source) = bad_msg.decode_receipt(build_signature_message_receipt_params(
        SignatureMessageReceiptParamsOverrides {
            accepted_form: Some(form),
        },
    )) else {
        unreachable!("malformed message must fail decode_receipt");
    };
    let Err(sig_source) = bad_sig.decode_receipt(build_digital_signature_receipt_params(
        DigitalSignatureReceiptParamsOverrides {
            accepted_form: Some(P256_SIGNATURE_FORM),
        },
    )) else {
        unreachable!("malformed signature must fail decode_receipt");
    };

    let cases = [
        (
            "bad_vk",
            bad_vk,
            valid_msg.clone(),
            valid_sig.clone(),
            P256VerifyDeclarationStage::VerifyingKeyReceiptDecode,
            vk_source,
        ),
        (
            "bad_msg",
            valid_vk.clone(),
            bad_msg,
            valid_sig,
            P256VerifyDeclarationStage::MessageReceiptDecode,
            msg_source,
        ),
        (
            "bad_sig",
            valid_vk,
            valid_msg,
            bad_sig,
            P256VerifyDeclarationStage::DigitalSignatureReceiptDecode,
            sig_source,
        ),
    ];

    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    for (label, vk, msg, sig, expected_stage, expected_source) in cases {
        // Act
        let outcome = poll_ready(port.verify(
            build_signature_verify_params(SignatureVerifyParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                idempotency_key: Some(stage_key),
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(vk),
                        message: Some(msg),
                        signature: Some(sig),
                    },
                )),
            }),
        ));

        // Assert
        let Err(err) = outcome else {
            unreachable!("{label} must fail receipt decode");
        };
        let expected_member = build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::SignatureDeclaration {
                    stage: expected_stage,
                    source: expected_source.clone(),
                },
            }),
        });
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            member_identifier: Some(P256_MEMBER_IDENTIFIER),
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(stage_key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_p256_error(P256ErrorParamsOverrides {
                    classification: Some(P256ErrorClassification::Verify {
                        reason: P256VerifyErrorReason::SignatureDeclaration {
                            stage: expected_stage,
                            source: expected_source,
                        },
                    }),
                }),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        assert_eq!(err, expected_outer, "{label}");
        assert_eq!(
            err.downcast_member_source::<P256Error>(),
            Some(&expected_member),
            "{label}",
        );
    }
} // verify_refuses_malformed_verifying_key_message_and_signature_receipts

/// Covers: CR-03, LC08, BRANCH-VERIFY-REFUSE-CONTEXT-OUTSIDE-STAGE-BOUNDS, BRANCH-VERIFY-REFUSE-EXCLUDED-KEY-COMMITMENT, BRANCH-VERIFY-REFUSE-SIGNER-KEY-COMMITMENT-MISMATCH, BRANCH-VERIFY-REFUSE-SIGNATURE-LAYER-OR-CONTEXT-MISMATCH
/// Contract: post-decode verify checks enforce narrowed declared_context_bounds, disallowed_component_commitments exclusion, cross-slot signer commitment equality, and cross-slot layer/context agreement in order.
/// Arrange: valid P-256 BaseChainExplicitContextIntent verify inputs plus variations for narrowed bounds (10..=20 vs 5-byte ctx), excluded verifying-key commitment, mismatched signer commitment, and mismatched signature layer/context.
/// Act: invoke ISignaturePort::verify for each variation.
/// Assert: each equals expected whole SignatureError and downcastable whole P256Error carrying exact DomainContextOutsideStageBounds, ExcludedKeyCommitment, SignerKeyCommitmentMismatch, or SignatureLayerOrContextMismatch.
#[test]
fn verify_enforces_stage_bounds_exclusion_and_cross_slot_checks() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let keypair = P256TestKeypair::default_test_keypair();
    let other_keypair = P256TestKeypair::from_scalar([0x33_u8; 32]);
    let form = SignatureMessageFormDescriptor::BaseChainExplicitContextIntent;
    let vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            key_commitment: Some(keypair.compressed_commitment),
            public_key_bytes: Some(keypair.compressed_public_key),
            ..VerifyingKeyViewOverrides::default()
        })),
    });
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                domain_context: Some(b"short".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
    let sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNATURE_FORM),
        view: Some(build_digital_signature_view(
            DigitalSignatureViewOverrides {
                scheme_id: Some(P256_SCHEME_ID),
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                signer_key_commitment: Some(keypair.compressed_commitment),
                ..DigitalSignatureViewOverrides::default()
            },
        )),
    });
    let other_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNATURE_FORM),
        view: Some(build_digital_signature_view(
            DigitalSignatureViewOverrides {
                scheme_id: Some(P256_SCHEME_ID),
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                signer_key_commitment: Some(other_keypair.compressed_commitment),
                ..DigitalSignatureViewOverrides::default()
            },
        )),
    });
    let wrong_layer_sig =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(P256_SIGNATURE_FORM),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(P256_SCHEME_ID),
                    layer_role: Some(SignatureLayerRole::UpstreamIngestAttestation),
                    context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                    signer_key_commitment: Some(keypair.compressed_commitment),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });

    let narrowed_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        declared_context_bounds: Some(build_signature_byte_width_bounds(
            SignatureByteWidthBoundsConstructorParamsOverrides {
                min_bytes: Some(10),
                max_bytes: Some(20),
            },
        )),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let excluded_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        disallowed_component_commitments: Some(BTreeSet::from([keypair.compressed_commitment])),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let normal_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let cases = [
        (
            "bounds",
            narrowed_plan,
            sig.clone(),
            P256VerifyErrorReason::DomainContextOutsideStageBounds {
                min_bytes: 10,
                max_bytes: 20,
                actual_bytes: 5,
            },
        ),
        (
            "excluded",
            excluded_plan,
            sig,
            P256VerifyErrorReason::ExcludedKeyCommitment,
        ),
        (
            "signer_mismatch",
            normal_plan.clone(),
            other_sig,
            P256VerifyErrorReason::SignerKeyCommitmentMismatch,
        ),
        (
            "layer_mismatch",
            normal_plan,
            wrong_layer_sig,
            P256VerifyErrorReason::SignatureLayerOrContextMismatch {
                expected_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                actual_layer_role: SignatureLayerRole::UpstreamIngestAttestation,
                expected_context_policy: SignatureContextPolicy::RequiredNonEmpty,
                actual_context_policy: SignatureContextPolicy::EmptyExternalStandard,
            },
        ),
    ];

    for (label, plan, target_sig, expected_reason) in cases {
        // Act
        let outcome = poll_ready(port.verify(
            build_signature_verify_params(SignatureVerifyParamsOverrides {
                plan_params: Some(plan),
            }),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                idempotency_key: Some(stage_key),
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(vk.clone()),
                        message: Some(msg.clone()),
                        signature: Some(target_sig),
                    },
                )),
            }),
        ));

        // Assert
        let Err(err) = outcome else {
            unreachable!("{label} must fail");
        };
        let expected_member = build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: expected_reason.clone(),
            }),
        });
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            member_identifier: Some(P256_MEMBER_IDENTIFIER),
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(stage_key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_p256_error(P256ErrorParamsOverrides {
                    classification: Some(P256ErrorClassification::Verify {
                        reason: expected_reason,
                    }),
                }),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        assert_eq!(err, expected_outer, "{label}");
        assert_eq!(
            err.downcast_member_source::<P256Error>(),
            Some(&expected_member),
            "{label}",
        );
    }
} // verify_enforces_stage_bounds_exclusion_and_cross_slot_checks
