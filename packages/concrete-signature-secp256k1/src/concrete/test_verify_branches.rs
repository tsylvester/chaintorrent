//! Unit tests covering pre-cryptographic `<Secp256k1Concrete as ISignaturePort>::verify` branches (receipt-form refusals, receipt decode failures, and runtime defense-in-depth layer/context checks) (`CR-03`, `IW-07`, `LC-13`, `X33`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    DigitalSignatureReceiptParams, DigitalSignatureViewOverrides, SignatureContextPolicy,
    SignatureLayerRole, SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageReceiptParams, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureStagePlanParamsInputOverrides, SignatureVerifyInputSlot,
    SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyFormDescriptor, VerifyingKeyReceiptParams,
    VerifyingKeyViewOverrides, arb_malformed_digital_signature_product,
    arb_malformed_signature_message_product, arb_malformed_verifying_key_product,
    build_digital_signature_product, build_digital_signature_view, build_signature_message_product,
    build_signature_message_view, build_signature_stage_plan_params, build_signing_key_product,
    build_signing_key_view, build_verifying_key_product, build_verifying_key_view,
};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification,
    SignatureErrorParamsOverrides, SignatureVerifyCause, build_signature_error_params,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};

use crate::concrete::test::{Secp256k1TestKeypair, draw_seeded, poll_ready};
use crate::concrete::{Secp256k1ConcreteOverrides, build_secp256k1_concrete};
use crate::declaration::{SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides, Secp256k1VerifyReason,
    build_secp256k1_error,
};

/// Covers: CR-03@v2, IW-07, LC-13, X33, BRANCH-VERIFY-RECEIPT-FORM-REFUSED@v2
/// Contract: pre-decode accept_signature_forms refusal on Verify rejects unaccepted verifying-key or digital-signature forms ahead of decoding, returning whole SignatureError ValueRefusal ReceiptFormRefusal with member_source None and has_unconsumed_signing_material false.
/// Arrange: Secp256k1Concrete, BaseChainExplicitContextIntent Verify plan, an Ed25519 VerifyingKeyProduct, and an Ed25519 DigitalSignatureProduct paired with a valid Secp256k1 VerifyingKeyProduct.
/// Act: invoke ISignaturePort::verify for both unaccepted slot combinations.
/// Assert: both errors equal exact expected outer SignatureError values (ValueRefusal Verify ReceiptFormRefusal for VerifyingKey then DigitalSignature), with member_source None and has_unconsumed_signing_material false.
#[test]
fn verify_refuses_unaccepted_receipt_forms_ahead_of_decode() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x21_u8; 32]);
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::BaseChainExplicitContextIntent),
        ..SignatureMessageConstructorParamsOverrides::default()
    });
    let valid_sig = poll_ready(concrete.sign(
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
                signing_material: Some(SigningMaterialSlot::Persistent(build_signing_key_product(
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
                ))),
                message: Some(msg.clone()),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect("valid signature");
    let ed_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::Ed25519),
        ..VerifyingKeyConstructorParamsOverrides::default()
    });
    let ed_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(DigitalSignatureFormDescriptor::Ed25519),
        ..DigitalSignatureConstructorParamsOverrides::default()
    });
    let verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });

    // Act
    let bad_vk_err = poll_ready(concrete.verify(
        verify_params.clone(),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(ed_vk),
                    message: Some(msg.clone()),
                    signature: Some(valid_sig),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("Ed25519 verifying key must be refused");
    let bad_sig_err = poll_ready(concrete.verify(
        verify_params,
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(build_verifying_key_product(
                        VerifyingKeyConstructorParamsOverrides {
                            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                                scheme_id: Some(SECP256K1_SCHEME_ID),
                                key_commitment: Some(keypair.compressed_commitment),
                                public_key_bytes: Some(keypair.compressed_pk.clone()),
                                ..VerifyingKeyViewOverrides::default()
                            })),
                            ..VerifyingKeyConstructorParamsOverrides::default()
                        },
                    )),
                    message: Some(msg),
                    signature: Some(ed_sig),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("Ed25519 digital signature must be refused");

    // Assert
    for (err, expected_slot) in [
        (bad_vk_err, SignatureVerifyInputSlot::VerifyingKey),
        (bad_sig_err, SignatureVerifyInputSlot::DigitalSignature),
    ] {
        let expected_outer = SignatureError::new(build_signature_error_params(
            SignatureErrorParamsOverrides {
                member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
                classification: Some(SignatureErrorClassification::Verify {
                    disposition: SignatureDisposition::ValueRefusal,
                    cause: SignatureVerifyCause::ReceiptFormRefusal { expected_slot },
                }),
                ..SignatureErrorParamsOverrides::default()
            },
        ));
        assert_eq!(err, expected_outer);
        assert!(err.member_source().is_none());
        assert!(!err.has_unconsumed_signing_material());
    }
} // verify_refuses_unaccepted_receipt_forms_ahead_of_decode

/// Covers: CR-03@v2, X33, BRANCH-VERIFY-RECEIPT-DECODE-FAILED@v2
/// Contract: post-acceptance decode_receipt failures on VerifyingKeyProduct, SignatureMessageProduct, or DigitalSignatureProduct wrap SignatureDeclarationError into Secp256k1VerifyReason::{VerifyingKeyReceipt, MessageReceipt, DigitalSignatureReceipt} with Error::source preserved.
/// Arrange: malformed Secp256k1 verifying key, message, and digital signature products constructed via signature-port invalidators alongside valid counterparts.
/// Act: invoke ISignaturePort::verify with each single malformed product in turn.
/// Assert: each error equals the exact expected outer SignatureError (ValueRefusal Verify), downcast Secp256k1Error matches the exact *Receipt member error with Error::source Some, and has_unconsumed_signing_material is false.
#[test]
fn verify_wraps_verifying_key_message_and_signature_receipt_decode_failures() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x22_u8; 32]);
    let valid_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(SECP256K1_SCHEME_ID),
            key_commitment: Some(keypair.compressed_commitment),
            public_key_bytes: Some(keypair.compressed_pk.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
        ..VerifyingKeyConstructorParamsOverrides::default()
    });
    let valid_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::BaseChainEip712DigestIntent),
        ..SignatureMessageConstructorParamsOverrides::default()
    });
    let valid_sig = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                    context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(build_signing_key_product(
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
                ))),
                message: Some(valid_msg.clone()),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect("valid sig");

    let bad_vk = draw_seeded(
        [0x81_u8; 32],
        arb_malformed_verifying_key_product(VerifyingKeyFormDescriptor::Secp256k1),
    );
    let expected_vk_decl = bad_vk
        .decode_receipt(VerifyingKeyReceiptParams {
            accepted_form: VerifyingKeyFormDescriptor::Secp256k1,
        })
        .expect_err("bad vk fails decode");
    let bad_msg = draw_seeded(
        [0x82_u8; 32],
        arb_malformed_signature_message_product(
            SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
        ),
    );
    let expected_msg_decl = bad_msg
        .decode_receipt(SignatureMessageReceiptParams {
            accepted_form: SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
        })
        .expect_err("bad msg fails decode");
    let bad_sig = draw_seeded(
        [0x83_u8; 32],
        arb_malformed_digital_signature_product(DigitalSignatureFormDescriptor::Secp256k1),
    );
    let expected_sig_decl = bad_sig
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: DigitalSignatureFormDescriptor::Secp256k1,
        })
        .expect_err("bad sig fails decode");
    let verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });

    // Act
    let vk_err = poll_ready(concrete.verify(
        verify_params.clone(),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(bad_vk),
                    message: Some(valid_msg.clone()),
                    signature: Some(valid_sig.clone()),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("malformed verifying key must fail");
    let msg_err = poll_ready(concrete.verify(
        verify_params.clone(),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(valid_vk.clone()),
                    message: Some(bad_msg),
                    signature: Some(valid_sig),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("malformed message must fail");
    let sig_err = poll_ready(concrete.verify(
        verify_params,
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(valid_vk),
                    message: Some(valid_msg),
                    signature: Some(bad_sig),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("malformed signature must fail");

    // Assert
    for (err, expected_reason) in [
        (
            vk_err,
            Secp256k1VerifyReason::VerifyingKeyReceipt(expected_vk_decl),
        ),
        (
            msg_err,
            Secp256k1VerifyReason::MessageReceipt(expected_msg_decl),
        ),
        (
            sig_err,
            Secp256k1VerifyReason::DigitalSignatureReceipt(expected_sig_decl),
        ),
    ] {
        let expected_member = build_secp256k1_error(Secp256k1ErrorOverrides {
            classification: Some(Secp256k1ErrorClassification::Verify {
                reason: expected_reason.clone(),
            }),
        });
        let expected_outer = SignatureError::new(build_signature_error_params(
            SignatureErrorParamsOverrides {
                member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
                classification: Some(SignatureErrorClassification::Verify {
                    disposition: SignatureDisposition::ValueRefusal,
                    cause: SignatureVerifyCause::MemberSource(Box::new(build_secp256k1_error(
                        Secp256k1ErrorOverrides {
                            classification: Some(Secp256k1ErrorClassification::Verify {
                                reason: expected_reason,
                            }),
                        },
                    ))),
                }),
                ..SignatureErrorParamsOverrides::default()
            },
        ));
        assert_eq!(err, expected_outer);
        assert!(!err.has_unconsumed_signing_material());
        let member = err
            .downcast_member_source::<Secp256k1Error>()
            .expect("downcast Secp256k1Error");
        assert_eq!(member, &expected_member);
        assert!(member.source().is_some());
    }
} // verify_wraps_verifying_key_message_and_signature_receipt_decode_failures

/// Covers: CR-03@v2, X33, BRANCH-VERIFY-PQ-ROTATION-OR-DISALLOWED-LAYER-CONTEXT@v2
/// Contract: runtime defense-in-depth on verify refuses PqAnchorRotationAndMigration on either message_view or signature_view with PqRotationAndMigrationAuthorityDenied and any other disallowed layer/context with DisallowedLayerOrContextPolicy.
/// Arrange: Secp256k1Concrete and decoded message/signature views carrying PqAnchorRotationAndMigration, HandshakeAndContent, and disallowed EmptyExternalStandard on ClaimVoucherAttestation.
/// Act: call check_verify_layer_and_context on each disallowed combination.
/// Assert: PQ rotation on message or signature yields PqRotationAndMigrationAuthorityDenied, and disallowed layer/context on message or signature yields DisallowedLayerOrContextPolicy.
#[test]
fn verify_runtime_defense_in_depth_refuses_pq_rotation_and_disallowed_layer_context() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let base_msg = build_signature_message_view(SignatureMessageViewOverrides {
        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
        ..SignatureMessageViewOverrides::default()
    });
    let pq_msg = build_signature_message_view(SignatureMessageViewOverrides {
        layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
        ..SignatureMessageViewOverrides::default()
    });
    let bad_layer_msg = build_signature_message_view(SignatureMessageViewOverrides {
        layer_role: Some(SignatureLayerRole::HandshakeAndContent),
        ..SignatureMessageViewOverrides::default()
    });
    let base_sig = build_digital_signature_view(DigitalSignatureViewOverrides {
        scheme_id: Some(SECP256K1_SCHEME_ID),
        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
        ..DigitalSignatureViewOverrides::default()
    });
    let pq_sig = build_digital_signature_view(DigitalSignatureViewOverrides {
        scheme_id: Some(SECP256K1_SCHEME_ID),
        layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
        ..DigitalSignatureViewOverrides::default()
    });
    let bad_policy_sig = build_digital_signature_view(DigitalSignatureViewOverrides {
        scheme_id: Some(SECP256K1_SCHEME_ID),
        layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
        ..DigitalSignatureViewOverrides::default()
    });

    // Act
    let pq_on_msg = concrete.check_verify_layer_and_context(&pq_msg, &base_sig);
    let pq_on_sig = concrete.check_verify_layer_and_context(&base_msg, &pq_sig);
    let bad_msg_layer = concrete.check_verify_layer_and_context(&bad_layer_msg, &base_sig);
    let bad_sig_policy = concrete.check_verify_layer_and_context(&base_msg, &bad_policy_sig);

    // Assert
    assert_eq!(
        pq_on_msg,
        Err(
            Secp256k1VerifyReason::PqRotationAndMigrationAuthorityDenied {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            }
        )
    );
    assert_eq!(
        pq_on_sig,
        Err(
            Secp256k1VerifyReason::PqRotationAndMigrationAuthorityDenied {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            }
        )
    );
    assert_eq!(
        bad_msg_layer,
        Err(Secp256k1VerifyReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        })
    );
    assert_eq!(
        bad_sig_policy,
        Err(Secp256k1VerifyReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::ClaimVoucherAttestation,
            context_policy: SignatureContextPolicy::EmptyExternalStandard,
        })
    );
} // verify_runtime_defense_in_depth_refuses_pq_rotation_and_disallowed_layer_context
