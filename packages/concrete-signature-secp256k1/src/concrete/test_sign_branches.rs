//! Unit tests covering pre-cryptographic `<Secp256k1Concrete as ISignaturePort>::sign` receipt-form refusals and receipt decode failures, single-use move recovery, and secret-free `WARN` telemetry (`CR-03`, `IW-07`, `LC-13`, `X33`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use signature_port::declaration::{
    SignatureContextPolicy, SignatureLayerRole, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureMessageReceiptParams, SignatureSignInputSlot,
    SignatureStagePlanParamsInputOverrides, SigningKeyConstructorParamsOverrides,
    SigningKeyFormDescriptor, SigningKeyReceiptParams, SigningKeyViewOverrides,
    SigningMaterialSlot, arb_malformed_signature_message_product,
    arb_malformed_single_use_signing_material, build_signature_message_product,
    build_signature_stage_plan_params, build_signing_key_view, build_single_use_signing_material,
};
use signature_port::error::{
    SignatureError, SignatureErrorClassification, SignatureErrorParamsOverrides,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, build_signature_error_params,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};

use crate::concrete::test::{Secp256k1TestKeypair, draw_seeded, poll_ready};
use crate::concrete::{
    SECP256K1_TRACING_TARGET, Secp256k1ConcreteOverrides, build_secp256k1_concrete,
};
use crate::declaration::{SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides, Secp256k1SignReason,
    build_secp256k1_error,
};

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-SIGN-RECEIPT-FORM-REFUSED
/// Contract: pre-decode accept_signature_forms refusal on Sign rejects unaccepted signing-key forms (Ed25519IdentitySeed) and forbidden PqAnchorRotationAndMigration plans ahead of decoding, returns whole SignatureError ValueRefusal ReceiptFormRefusal with member_source None, preserves SingleUseSigningMaterial by move, and emits a WARN outcome event inside concrete_signature_secp256k1.
/// Arrange: Secp256k1Concrete, an Ed25519 SingleUseSigningMaterial for a BaseChainExplicitContextIntent Sign plan, and a Secp256k1 SingleUseSigningMaterial paired with a PqAnchorRotationNonEmptyContext plan, with telemetry capture armed.
/// Act: call ISignaturePort::sign for both unaccepted inputs and finish telemetry capture.
/// Assert: both errors equal exact expected outer SignatureError values (ValueRefusal, Sign, ReceiptFormRefusal SigningKey then MessageTranscript, member_source None, default stage_idempotency_key), move-recover SingleUseSigningMaterial intact, and emit two WARN events with required refusal fields linked to concrete_signature_secp256k1 spans.
#[test]
fn sign_refuses_unaccepted_receipt_forms_and_recovers_single_use_material() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x07_u8; 32]);
    let ed_single_use = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
        ..SigningKeyConstructorParamsOverrides::default()
    });
    let ed_expected = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
        ..SigningKeyConstructorParamsOverrides::default()
    });
    let secp_single_use = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(SECP256K1_SCHEME_ID),
            public_key_commitment: Some(keypair.compressed_commitment),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                    ..SecretWrapperConstructorParamsOverrides::default()
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
        ..SigningKeyConstructorParamsOverrides::default()
    });
    let secp_expected = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(SECP256K1_SCHEME_ID),
            public_key_commitment: Some(keypair.compressed_commitment),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                    ..SecretWrapperConstructorParamsOverrides::default()
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
        ..SigningKeyConstructorParamsOverrides::default()
    });
    let expected_bad_key_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                    expected_slot: SignatureSignInputSlot::SigningKey,
                },
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let expected_rotation_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                    expected_slot: SignatureSignInputSlot::MessageTranscript,
                },
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(keypair.compressed_commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![SECP256K1_TRACING_TARGET.to_owned()]),
        ..ArmCaptureParamsOverrides::default()
    }));

    // Act
    let bad_key_err = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(ed_single_use)),
                message: Some(build_signature_message_product(
                    SignatureMessageConstructorParamsOverrides {
                        form_descriptor: Some(
                            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
                        ),
                        ..SignatureMessageConstructorParamsOverrides::default()
                    },
                )),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect_err("Ed25519 signing key must be refused");
    let rotation_err = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(secp_single_use)),
                message: Some(build_signature_message_product(
                    SignatureMessageConstructorParamsOverrides {
                        form_descriptor: Some(
                            SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
                        ),
                        ..SignatureMessageConstructorParamsOverrides::default()
                    },
                )),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect_err("PqAnchorRotationAndMigration must be refused on secp256k1");
    let captured = guard.finish();

    // Assert
    assert_eq!(bad_key_err, expected_bad_key_outer);
    assert!(bad_key_err.member_source().is_none());
    assert_eq!(
        bad_key_err.into_unconsumed_signing_material(),
        Some(ed_expected)
    );

    assert_eq!(rotation_err, expected_rotation_outer);
    assert!(rotation_err.member_source().is_none());
    assert_eq!(
        rotation_err.into_unconsumed_signing_material(),
        Some(secp_expected)
    );

    assert_eq!(captured.spans.len(), 2);
    assert_eq!(captured.events.len(), 2);
    for (idx, expected_slot) in ["signing_key", "message_transcript"]
        .into_iter()
        .enumerate()
    {
        let ev = &captured.events[idx];
        assert_eq!(ev.level, tracing::Level::WARN);
        assert_eq!(ev.parent_span_id, Some(captured.spans[idx].id));
        assert_eq!(ev.field("outcome"), Some("err"));
        assert_eq!(ev.field("disposition"), Some("value_refusal"));
        assert_eq!(ev.field("cause_kind"), Some("refusal_detail"));
        assert_eq!(ev.field("refusal_kind"), Some("receipt_form_refusal"));
        assert_eq!(ev.field("expected_slot"), Some(expected_slot));
        assert!(ev.field("duration_micros").is_some());
        assert!(ev.field("safe_recovery_action").is_some());
        assert!(ev.field("unconsumed_signing_key_form").is_some());
    }
} // sign_refuses_unaccepted_receipt_forms_and_recovers_single_use_material

/// Covers: CR-03, X33, BRANCH-SIGN-KEY-OR-MESSAGE-RECEIPT-DECODE-FAILED
/// Contract: post-acceptance decode_receipt failures on SigningMaterialSlot or SignatureMessageProduct wrap SignatureDeclarationError into Secp256k1SignReason::{SigningKeyReceipt, MessageReceipt} with Error::source preserved, return whole SignatureError ValueRefusal, and recover SingleUseSigningMaterial by move.
/// Arrange: malformed Secp256k1IdentityScalar SingleUseSigningMaterial and malformed BaseChainEip712DigestIntent SignatureMessageProduct constructed via signature-port invalidators.
/// Act: invoke ISignaturePort::sign for the malformed signing key and then for the malformed message with a valid SingleUseSigningMaterial.
/// Assert: both errors equal exact expected outer SignatureError values, downcast Secp256k1Error values equal exact SigningKeyReceipt / MessageReceipt member errors with Error::source Some, and move-recovered SingleUseSigningMaterial values match intact.
#[test]
fn sign_wraps_key_and_message_receipt_decode_failures_and_recovers_single_use() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x09_u8; 32]);
    let malformed_su = draw_seeded(
        [0x71_u8; 32],
        arb_malformed_single_use_signing_material(
            SigningKeyFormDescriptor::Secp256k1IdentityScalar,
        ),
    );
    let expected_malformed_su = draw_seeded(
        [0x71_u8; 32],
        arb_malformed_single_use_signing_material(
            SigningKeyFormDescriptor::Secp256k1IdentityScalar,
        ),
    );
    let expected_key_decl_err = expected_malformed_su
        .decode_receipt(SigningKeyReceiptParams {
            accepted_form: SigningKeyFormDescriptor::Secp256k1IdentityScalar,
        })
        .expect_err("malformed signing key fails decode");
    let malformed_eip712_msg = draw_seeded(
        [0x72_u8; 32],
        arb_malformed_signature_message_product(
            SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
        ),
    );
    let expected_msg_decl_err = malformed_eip712_msg
        .decode_receipt(SignatureMessageReceiptParams {
            accepted_form: SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
        })
        .expect_err("malformed message fails decode");

    let expected_key_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::SigningKeyReceipt(expected_key_decl_err.clone()),
            unconsumed_signing_material: None,
        }),
    });
    let expected_key_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: Secp256k1SignReason::SigningKeyReceipt(expected_key_decl_err),
                            unconsumed_signing_material: None,
                        }),
                    }),
                )),
                unconsumed_signing_material: Some(draw_seeded(
                    [0x71_u8; 32],
                    arb_malformed_single_use_signing_material(
                        SigningKeyFormDescriptor::Secp256k1IdentityScalar,
                    ),
                )),
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));

    let expected_msg_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::MessageReceipt(expected_msg_decl_err.clone()),
            unconsumed_signing_material: None,
        }),
    });
    let expected_msg_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: Secp256k1SignReason::MessageReceipt(expected_msg_decl_err),
                            unconsumed_signing_material: None,
                        }),
                    }),
                )),
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(keypair.compressed_commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let expected_valid_su =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(SECP256K1_SCHEME_ID),
                public_key_commitment: Some(keypair.compressed_commitment),
                signing_key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                        ..SecretWrapperConstructorParamsOverrides::default()
                    },
                )),
                ..SigningKeyViewOverrides::default()
            })),
            ..SigningKeyConstructorParamsOverrides::default()
        });
    let eip712_params = build_signature_sign_params(SignatureSignParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });

    // Act
    let key_err = poll_ready(concrete.sign(
        eip712_params.clone(),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(malformed_su)),
                message: Some(build_signature_message_product(
                    SignatureMessageConstructorParamsOverrides {
                        form_descriptor: Some(
                            SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
                        ),
                        ..SignatureMessageConstructorParamsOverrides::default()
                    },
                )),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect_err("malformed signing key receipt must fail");
    let msg_err = poll_ready(concrete.sign(
        eip712_params,
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(keypair.compressed_commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    }),
                )),
                message: Some(malformed_eip712_msg),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect_err("malformed message receipt must fail");

    // Assert
    assert_eq!(key_err, expected_key_outer);
    let key_member = key_err
        .downcast_member_source::<Secp256k1Error>()
        .expect("downcast Secp256k1Error");
    assert_eq!(key_member, &expected_key_member);
    assert!(key_member.source().is_some());
    assert_eq!(
        key_err.into_unconsumed_signing_material(),
        Some(expected_malformed_su)
    );

    assert_eq!(msg_err, expected_msg_outer);
    let msg_member = msg_err
        .downcast_member_source::<Secp256k1Error>()
        .expect("downcast Secp256k1Error");
    assert_eq!(msg_member, &expected_msg_member);
    assert!(msg_member.source().is_some());
    assert_eq!(
        msg_err.into_unconsumed_signing_material(),
        Some(expected_valid_su)
    );
} // sign_wraps_key_and_message_receipt_decode_failures_and_recovers_single_use
