//! Unit tests covering cross-domain, truncated-context, replay-nonce (`IntentNonce` and `VoucherNonce`), cross-layer, and `X33` `PqAnchorRotationAndMigration` fail-closed substitution rejections (`CR-03`, `IW-07`, `LC-13`, `X33`).

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    IntentNonceConstructorParamsOverrides, VoucherNonceConstructorParamsOverrides,
    build_intent_nonce, build_voucher_nonce,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    DigitalSignatureReceiptParams, DigitalSignatureViewOverrides, SignatureLayerRole,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageViewOverrides, SignatureOperationKind, SignatureReplayBinding,
    SignatureStagePlanParamsInputOverrides, SignatureVerifyInputSlot,
    SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyViewOverrides,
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

use crate::concrete::test::{Secp256k1TestKeypair, poll_ready};
use crate::concrete::{Secp256k1ConcreteOverrides, build_secp256k1_concrete};
use crate::declaration::{SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides, Secp256k1VerifyReason,
    build_secp256k1_error,
};

/// Covers: CR-03@v2, IW-07, LC-13, X33, BRANCH-VERIFY-INVALID-SIGNATURE-HIGH-S-OR-CRYPTO-REJECTED@v2, BRANCH-VERIFY-RECEIPT-FORM-REFUSED@v2
/// Contract: cross-domain, truncated-context, replay-nonce (IntentNonce and VoucherNonce), cross-layer, and X33 PqAnchorRotationAndMigration substitutions are rejected fail-closed.
/// Arrange: valid signed BaseChainExplicitContextIntent (context "chaintorrent.base.v1", counter 10) and ClaimVoucherNonEmptyContext (context "chaintorrent.voucher.v1", nonce 5), plus substituted messages changing domain_context, truncating context, bumping IntentNonce/VoucherNonce, swapping layer role, and a PqAnchorRotationAndMigration verify call.
/// Act: verify each substituted message against the original signature and attempt PqAnchorRotationAndMigration verification.
/// Assert: cross-domain, truncated-context, IntentNonce, VoucherNonce, and cross-layer substitutions equal exact expected outer ValueRefusal SignatureError and downcast Secp256k1Error VerificationRejected; and PqAnchorRotationAndMigration equals exact expected outer ReceiptFormRefusal { expected_slot: MessageTranscript } with member_source None.
#[test]
fn cross_domain_truncated_context_replay_nonce_and_x33_rotation_substitutions_fail_closed() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x32_u8; 32]);
    let vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(SECP256K1_SCHEME_ID),
            key_commitment: Some(keypair.compressed_commitment),
            public_key_bytes: Some(keypair.compressed_pk.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
        ..VerifyingKeyConstructorParamsOverrides::default()
    });
    let base_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                domain_context: Some(b"chaintorrent.base.v1".to_vec()),
                replay_binding: Some(SignatureReplayBinding::ExplicitIntentCounter(
                    build_intent_nonce(IntentNonceConstructorParamsOverrides {
                        counter: Some(10),
                        ..IntentNonceConstructorParamsOverrides::default()
                    }),
                )),
                message_bytes: Some(b"payload-bytes".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
        ..SignatureMessageConstructorParamsOverrides::default()
    });
    let base_sig = poll_ready(concrete.sign(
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
                message: Some(base_msg),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect("base sign");

    let voucher_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                domain_context: Some(b"chaintorrent.voucher.v1".to_vec()),
                replay_binding: Some(SignatureReplayBinding::ExplicitVoucherIdentifier(
                    build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
                        nonce: Some(5),
                        ..VoucherNonceConstructorParamsOverrides::default()
                    }),
                )),
                message_bytes: Some(b"voucher-payload-bytes".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
        ..SignatureMessageConstructorParamsOverrides::default()
    });
    let voucher_sig = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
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
                message: Some(voucher_msg),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect("voucher sign");

    let base_verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let voucher_verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });

    let base_sig_view = base_sig
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: DigitalSignatureFormDescriptor::Secp256k1,
        })
        .expect("decode base sig");
    let base_sig_retagged_as_voucher =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                    signer_key_commitment: Some(keypair.compressed_commitment),
                    signature_bytes: Some(base_sig_view.signature_bytes),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
            ..DigitalSignatureConstructorParamsOverrides::default()
        });

    let substitution_cases = [
        (
            base_verify_params.clone(),
            build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                view: Some(build_signature_message_view(
                    SignatureMessageViewOverrides {
                        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                        domain_context: Some(b"chaintorrent.base.v2".to_vec()),
                        replay_binding: Some(SignatureReplayBinding::ExplicitIntentCounter(
                            build_intent_nonce(IntentNonceConstructorParamsOverrides {
                                counter: Some(10),
                                ..IntentNonceConstructorParamsOverrides::default()
                            }),
                        )),
                        message_bytes: Some(b"payload-bytes".to_vec()),
                        ..SignatureMessageViewOverrides::default()
                    },
                )),
                ..SignatureMessageConstructorParamsOverrides::default()
            }),
            base_sig.clone(),
        ),
        (
            base_verify_params.clone(),
            build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                view: Some(build_signature_message_view(
                    SignatureMessageViewOverrides {
                        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                        domain_context: Some(b"chaintorrent.base.v".to_vec()),
                        replay_binding: Some(SignatureReplayBinding::ExplicitIntentCounter(
                            build_intent_nonce(IntentNonceConstructorParamsOverrides {
                                counter: Some(10),
                                ..IntentNonceConstructorParamsOverrides::default()
                            }),
                        )),
                        message_bytes: Some(b"1payload-bytes".to_vec()),
                        ..SignatureMessageViewOverrides::default()
                    },
                )),
                ..SignatureMessageConstructorParamsOverrides::default()
            }),
            base_sig.clone(),
        ),
        (
            base_verify_params,
            build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                view: Some(build_signature_message_view(
                    SignatureMessageViewOverrides {
                        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                        domain_context: Some(b"chaintorrent.base.v1".to_vec()),
                        replay_binding: Some(SignatureReplayBinding::ExplicitIntentCounter(
                            build_intent_nonce(IntentNonceConstructorParamsOverrides {
                                counter: Some(11),
                                ..IntentNonceConstructorParamsOverrides::default()
                            }),
                        )),
                        message_bytes: Some(b"payload-bytes".to_vec()),
                        ..SignatureMessageViewOverrides::default()
                    },
                )),
                ..SignatureMessageConstructorParamsOverrides::default()
            }),
            base_sig.clone(),
        ),
        (
            voucher_verify_params.clone(),
            build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                view: Some(build_signature_message_view(
                    SignatureMessageViewOverrides {
                        layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                        domain_context: Some(b"chaintorrent.voucher.v1".to_vec()),
                        replay_binding: Some(SignatureReplayBinding::ExplicitVoucherIdentifier(
                            build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
                                nonce: Some(6),
                                ..VoucherNonceConstructorParamsOverrides::default()
                            }),
                        )),
                        message_bytes: Some(b"voucher-payload-bytes".to_vec()),
                        ..SignatureMessageViewOverrides::default()
                    },
                )),
                ..SignatureMessageConstructorParamsOverrides::default()
            }),
            voucher_sig,
        ),
        (
            voucher_verify_params,
            build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                view: Some(build_signature_message_view(
                    SignatureMessageViewOverrides {
                        layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                        domain_context: Some(b"chaintorrent.base.v1".to_vec()),
                        replay_binding: Some(SignatureReplayBinding::ExplicitVoucherIdentifier(
                            build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
                                nonce: Some(10),
                                ..VoucherNonceConstructorParamsOverrides::default()
                            }),
                        )),
                        message_bytes: Some(b"payload-bytes".to_vec()),
                        ..SignatureMessageViewOverrides::default()
                    },
                )),
                ..SignatureMessageConstructorParamsOverrides::default()
            }),
            base_sig_retagged_as_voucher,
        ),
    ];

    // Act
    let mut rejected_errors = Vec::new();
    for (verify_params, sub_msg, sig) in substitution_cases {
        let err = poll_ready(concrete.verify(
            verify_params,
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(vk.clone()),
                        message: Some(sub_msg),
                        signature: Some(sig),
                    },
                )),
                ..SignatureVerifyPayloadOverrides::default()
            }),
        ))
        .expect_err("substitution must fail closed");
        rejected_errors.push(err);
    }
    let pq_rotation_err = poll_ready(concrete.verify(
        build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Verify),
                    layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(vk),
                    message: Some(build_signature_message_product(
                        SignatureMessageConstructorParamsOverrides {
                            form_descriptor: Some(
                                SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
                            ),
                            ..SignatureMessageConstructorParamsOverrides::default()
                        },
                    )),
                    signature: Some(base_sig),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("X33 PqAnchorRotationAndMigration verify must be refused");

    // Assert
    let expected_rejected_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Verify {
            reason: Secp256k1VerifyReason::VerificationRejected,
        }),
    });
    for err in rejected_errors {
        let expected_rejected_outer = SignatureError::new(build_signature_error_params(
            SignatureErrorParamsOverrides {
                member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
                classification: Some(SignatureErrorClassification::Verify {
                    disposition: SignatureDisposition::ValueRefusal,
                    cause: SignatureVerifyCause::MemberSource(Box::new(build_secp256k1_error(
                        Secp256k1ErrorOverrides {
                            classification: Some(Secp256k1ErrorClassification::Verify {
                                reason: Secp256k1VerifyReason::VerificationRejected,
                            }),
                        },
                    ))),
                }),
                ..SignatureErrorParamsOverrides::default()
            },
        ));
        assert_eq!(err, expected_rejected_outer);
        assert_eq!(
            err.downcast_member_source::<Secp256k1Error>(),
            Some(&expected_rejected_member)
        );
    }

    let expected_pq_rotation_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            classification: Some(SignatureErrorClassification::Verify {
                disposition: SignatureDisposition::ValueRefusal,
                cause: SignatureVerifyCause::ReceiptFormRefusal {
                    expected_slot: SignatureVerifyInputSlot::MessageTranscript,
                },
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    assert_eq!(pq_rotation_err, expected_pq_rotation_outer);
    assert!(pq_rotation_err.member_source().is_none());
} // cross_domain_truncated_context_replay_nonce_and_x33_rotation_substitutions_fail_closed
