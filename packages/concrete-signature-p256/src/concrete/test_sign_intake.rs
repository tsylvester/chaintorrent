//! Intake `ISignaturePort::sign` refusal tests for [`super`] covering pre-decode acceptance
//! refusals, signing-key and message receipt-decode refusals, single-use move recovery, and
//! secret-free `WARN` telemetry (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use signature_port::declaration::{
    SignatureContextPolicy, SignatureInputSlot, SignatureLayerRole,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageReceiptParamsOverrides, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureStagePlanParamsInputOverrides, SigningKeyConstructorParamsOverrides,
    SigningKeyFormDescriptor, SigningKeyReceiptParamsOverrides, SigningMaterialSlot,
    arb_malformed_signature_message_product, arb_malformed_single_use_signing_material,
    build_signature_message_product, build_signature_message_receipt_params,
    build_signature_message_view, build_signature_stage_plan_params,
    build_signing_key_receipt_params, build_single_use_signing_material,
};
use signature_port::error::{
    SignatureDisposition, SignatureErrorCause, SignatureErrorConstructorParamsOverrides,
    SignatureRefusalDetail, build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};

use crate::declaration::{P256_MEMBER_IDENTIFIER, P256_SIGNING_KEY_FORM};
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorKind, P256ErrorParamsOverrides,
    P256SignDeclarationStage, P256SignErrorReason, build_p256_error,
};

use super::test::{CONCRETE_TELEMETRY_TARGET, draw_first, poll_ready};
use super::{P256SignatureConcreteParamsOverrides, build_p256_signature_concrete};

/// Covers: CR-03, IW-07, LC-13, LC08, BRANCH-SIGN-REFUSE-UNACCEPTED-FORM
/// Contract: pre-decode accept_signature_forms refuses wrong operation, wrong signing-key scheme, disallowed layer role, and disallowed context policy ahead of decode_receipt while recovering unconsumed SingleUseSigningMaterial by move and emitting a secret-free WARN event.
/// Arrange: built P256SignatureConcrete and four unaccepted Sign payloads (Verify plan, Ed25519 key, PqAnchorRotationAndMigration layer, and ClaimVoucher with EmptyExternalStandard).
/// Act: invoke ISignaturePort::sign under telemetry capture for each unaccepted payload.
/// Assert: every call equals expected whole SignatureError (ValueRefusal, ReceiptFormRefusal { expected_slot }, stage_idempotency_key, and unconsumed SingleUseSigningMaterial), has member_source() == None, recovers intact SingleUseSigningMaterial by move, and emits one WARN event carrying disposition == "value_refusal", reason_kind == "signature_acceptance", and expected_slot.
#[test]
fn sign_refuses_unaccepted_forms_before_decode_recovering_single_use_and_emitting_warn() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let voucher_form = SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext;
    let valid_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(voucher_form),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(voucher_form.layer_role()),
                context_policy: Some(voucher_form.context_policy()),
                domain_context: Some(b"chaintorrent.voucher.v1".to_vec()),
                message_bytes: Some(b"claim-voucher-payload".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
    let wrong_op_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(voucher_form.layer_role()),
        context_policy: Some(voucher_form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let valid_sign_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            layer_role: Some(voucher_form.layer_role()),
            context_policy: Some(voucher_form.context_policy()),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let pq_layer_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let pq_layer_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext),
            view: None,
        });
    let empty_ctx_claim_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
            context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
            ..SignatureStagePlanParamsInputOverrides::default()
        });

    let cases = [
        (
            "wrong_operation",
            wrong_op_plan,
            P256_SIGNING_KEY_FORM,
            valid_msg.clone(),
            SignatureInputSlot::SigningKey,
        ),
        (
            "foreign_scheme_key",
            valid_sign_plan,
            SigningKeyFormDescriptor::Ed25519IdentitySeed,
            valid_msg.clone(),
            SignatureInputSlot::SigningKey,
        ),
        (
            "disallowed_pq_rotation_layer",
            pq_layer_plan,
            P256_SIGNING_KEY_FORM,
            pq_layer_msg,
            SignatureInputSlot::MessageTranscript,
        ),
        (
            "disallowed_empty_context_on_claim_voucher",
            empty_ctx_claim_plan,
            P256_SIGNING_KEY_FORM,
            valid_msg,
            SignatureInputSlot::MessageTranscript,
        ),
    ];

    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    for (label, plan, key_form, msg, expected_slot) in cases {
        // Act
        let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
            targets: Some(vec![String::from(CONCRETE_TELEMETRY_TARGET)]),
            max_records: Some(32),
        }));
        let outcome = poll_ready(port.sign(
            build_signature_sign_params(SignatureSignParamsOverrides {
                plan_params: Some(plan),
            }),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                idempotency_key: Some(stage_key),
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::SingleUse(
                        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                            form_descriptor: Some(key_form),
                            view: None,
                        }),
                    )),
                    message: Some(msg),
                })),
            }),
        ));
        let telemetry = guard.finish();

        // Assert
        let Err(err) = outcome else {
            unreachable!("{label} must fail pre-decode acceptance");
        };
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            member_identifier: Some(P256_MEMBER_IDENTIFIER),
            operation: Some(SignatureOperationKind::Sign),
            stage_idempotency_key: Some(Some(stage_key)),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReceiptFormRefusal { expected_slot },
            )),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(key_form),
                    view: None,
                },
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        assert_eq!(err, expected_outer, "{label}");
        assert!(err.member_source().is_none(), "{label}");
        assert_eq!(
            err.into_unconsumed_signing_material(),
            Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(key_form),
                    view: None,
                },
            )),
            "{label}",
        );

        assert_eq!(telemetry.spans.len(), 1, "{label}");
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
} // sign_refuses_unaccepted_forms_before_decode_recovering_single_use_and_emitting_warn

/// Covers: CR-03, LC08, BRANCH-SIGN-REFUSE-SIGNING-KEY-RECEIPT-DECODE
/// Contract: when borrow-only SigningMaterialSlot::decode_receipt fails under accepted P256_SIGNING_KEY_FORM, sign preserves SingleUseSigningMaterial unconsumed and lifts P256SignErrorReason::SignatureDeclaration with stage SigningKeyReceiptDecode.
/// Arrange: malformed EcdsaP256IdentityScalar SingleUseSigningMaterial drawn deterministically from arb_malformed_single_use_signing_material alongside a valid UpstreamIngestEmptyContext message.
/// Act: invoke ISignaturePort::sign over the malformed single-use material.
/// Assert: returns expected whole SignatureError carrying downcastable whole P256Error with stage SigningKeyReceiptDecode and exact matching source, and recovers exact unconsumed SingleUseSigningMaterial by move.
#[test]
fn sign_refuses_malformed_signing_key_receipt_and_recovers_single_use() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let malformed_su = draw_first(
        arb_malformed_single_use_signing_material(P256_SIGNING_KEY_FORM),
        0x61,
    );
    let malformed_su_outer = draw_first(
        arb_malformed_single_use_signing_material(P256_SIGNING_KEY_FORM),
        0x61,
    );
    let malformed_su_expected = draw_first(
        arb_malformed_single_use_signing_material(P256_SIGNING_KEY_FORM),
        0x61,
    );
    let Err(expected_source) = malformed_su_expected.decode_receipt(
        build_signing_key_receipt_params(SigningKeyReceiptParamsOverrides {
            accepted_form: Some(P256_SIGNING_KEY_FORM),
        }),
    ) else {
        unreachable!("malformed signing material must fail decode_receipt");
    };
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let outcome = poll_ready(port.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(plan),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: Some(stage_key),
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(malformed_su)),
                message: Some(msg),
            })),
        }),
    ));

    // Assert
    let Err(err) = outcome else {
        unreachable!("malformed signing key receipt must fail");
    };
    let expected_member = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SignatureDeclaration {
                stage: P256SignDeclarationStage::SigningKeyReceiptDecode,
                source: expected_source.clone(),
            },
            unconsumed_signing_material: None,
        }),
    });
    let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
        member_identifier: Some(P256_MEMBER_IDENTIFIER),
        operation: Some(SignatureOperationKind::Sign),
        stage_idempotency_key: Some(Some(stage_key)),
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::SignatureDeclaration {
                        stage: P256SignDeclarationStage::SigningKeyReceiptDecode,
                        source: expected_source,
                    },
                    unconsumed_signing_material: None,
                }),
            }),
        ))),
        unconsumed_signing_material: Some(Some(malformed_su_outer)),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.downcast_member_source::<P256Error>(),
        Some(&expected_member),
    );
    assert_eq!(
        err.into_unconsumed_signing_material(),
        Some(malformed_su_expected),
    );
} // sign_refuses_malformed_signing_key_receipt_and_recovers_single_use

/// Covers: CR-03, LC08, BRANCH-SIGN-REFUSE-MESSAGE-RECEIPT-DECODE
/// Contract: when SignatureMessageProduct::decode_receipt fails after signing-key decode, sign preserves SingleUseSigningMaterial unconsumed and lifts P256SignDeclarationStage::MessageReceiptDecode.
/// Arrange: valid SingleUseSigningMaterial and malformed UpstreamIngestEmptyContext SignatureMessageProduct drawn deterministically from arb_malformed_signature_message_product.
/// Act: invoke ISignaturePort::sign over the malformed message product.
/// Assert: returns expected whole SignatureError carrying downcastable whole P256Error with stage MessageReceiptDecode and exact matching source, and recovers intact unconsumed SingleUseSigningMaterial by move.
#[test]
fn sign_refuses_malformed_message_receipt_and_recovers_single_use() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let malformed_msg = draw_first(arb_malformed_signature_message_product(form), 0x63);
    let Err(expected_source) = malformed_msg.decode_receipt(
        build_signature_message_receipt_params(SignatureMessageReceiptParamsOverrides {
            accepted_form: Some(form),
        }),
    ) else {
        unreachable!("malformed message product must fail decode_receipt");
    };
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let outcome = poll_ready(port.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(plan),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: Some(stage_key),
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(P256_SIGNING_KEY_FORM),
                        view: None,
                    }),
                )),
                message: Some(malformed_msg),
            })),
        }),
    ));

    // Assert
    let Err(err) = outcome else {
        unreachable!("malformed message receipt must fail");
    };
    let expected_member = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SignatureDeclaration {
                stage: P256SignDeclarationStage::MessageReceiptDecode,
                source: expected_source.clone(),
            },
            unconsumed_signing_material: None,
        }),
    });
    let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
        member_identifier: Some(P256_MEMBER_IDENTIFIER),
        operation: Some(SignatureOperationKind::Sign),
        stage_idempotency_key: Some(Some(stage_key)),
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::SignatureDeclaration {
                        stage: P256SignDeclarationStage::MessageReceiptDecode,
                        source: expected_source,
                    },
                    unconsumed_signing_material: None,
                }),
            }),
        ))),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: None,
            },
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.downcast_member_source::<P256Error>(),
        Some(&expected_member),
    );
    assert_eq!(
        err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: None,
            },
        )),
    );
} // sign_refuses_malformed_message_receipt_and_recovers_single_use
