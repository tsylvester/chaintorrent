//! Cryptographic refusal, defensive output-encode, and compressed/uncompressed success
//! `ISignaturePort::verify` tests for [`super`] (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::MIN_ECDSA_P256_SIGNATURE_BYTES;
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureViewOverrides,
    SignatureContextPolicy, SignatureDeclarationError, SignatureLayerRole,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageReceiptParamsOverrides, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureStagePlanParamsInputOverrides, SignatureVerificationFormDescriptor,
    SignatureVerificationReceiptParamsOverrides, SignatureVerificationViewOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyViewOverrides,
    build_digital_signature_product, build_digital_signature_view, build_signature_message_product,
    build_signature_message_receipt_params, build_signature_message_view,
    build_signature_stage_plan_params, build_signature_verification_receipt_params,
    build_signature_verification_view, build_signing_key_product, build_signing_key_view,
    build_verifying_key_product, build_verifying_key_view,
};
use signature_port::error::{
    SignatureErrorCause, SignatureErrorConstructorParamsOverrides, build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};

use crate::declaration::{
    P256_MEMBER_IDENTIFIER, P256_SCHEME_ID, P256_SIGNATURE_FORM, P256_SIGNING_KEY_FORM,
    P256_VERIFICATION_FORM, P256_VERIFYING_KEY_FORM,
};
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorKind, P256ErrorParamsOverrides,
    P256VerifyDeclarationStage, P256VerifyErrorReason, build_p256_error,
};

use super::test::{CONCRETE_TELEMETRY_TARGET, P256TestKeypair, poll_ready};
use super::verify::encode_verification_output;
use super::{P256SignatureConcreteParamsOverrides, build_p256_signature_concrete};

/// Covers: CR-03, LC-13, LC08, BRANCH-VERIFY-REFUSE-INVALID-VERIFYING-KEY-ENCODING, BRANCH-VERIFY-REFUSE-VERIFYING-KEY-COMMITMENT-MISMATCH, BRANCH-VERIFY-REFUSE-INVALID-SIGNATURE-ENCODING, BRANCH-VERIFY-REFUSE-VERIFICATION-FAILED, BRANCH-VERIFY-REFUSE-OUTPUT-ENCODE
/// Contract: verify confines invalid SEC1 points to InvalidVerifyingKeyEncoding, rejects compressed/uncompressed commitment substitution as VerifyingKeyCommitmentMismatch, confines malformed fixed/DER signatures to InvalidSignatureEncoding, confines signature/message mismatches to VerificationFailed, and maps SignatureVerificationProduct::try_new errors to VerificationOutputEncode.
/// Arrange: invalid SEC1 verifying key (bad tag 0x05), valid compressed SEC1 point carrying uncompressed commitment, malformed 64-byte all-zero-r and 66-byte non-canonical DER signatures, tampered message, and invalid all-zero SignatureVerificationView.
/// Act: invoke ISignaturePort::verify on each case (capturing telemetry on VerificationFailed) and invoke encode_verification_output directly.
/// Assert: every verify case equals expected whole SignatureError and downcastable whole P256Error without vendor type leakage, VerificationFailed emits one WARN event carrying reason_kind == "verification_failed", and encode_verification_output equals expected whole P256Error with VerificationOutputEncode and ZeroPublicKeyCommitment.
#[test]
fn verify_confines_crypto_point_commitment_encoding_mismatch_and_output_encode_refusals() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let keypair = P256TestKeypair::default_test_keypair();
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                message_bytes: Some(b"pkg@1.0.0:sha512-crypto-errors".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
    let valid_sig = match poll_ready(port.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Sign),
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(build_signing_key_product(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(P256_SIGNING_KEY_FORM),
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(P256_SCHEME_ID),
                            public_key_commitment: Some(keypair.compressed_commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor(),
                                    ),
                                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                    },
                ))),
                message: Some(msg.clone()),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    )) {
        Ok(sig) => sig,
        Err(err) => unreachable!("valid sign setup failed: {err}"),
    };
    let compressed_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            key_commitment: Some(keypair.compressed_commitment),
            public_key_bytes: Some(keypair.compressed_public_key.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
    });
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let mut bad_sec1 = vec![0x05_u8; 33];
    bad_sec1[1] = 0x11_u8;
    let bad_sec1_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            key_commitment: Some(keypair.compressed_commitment),
            public_key_bytes: Some(bad_sec1),
            ..VerifyingKeyViewOverrides::default()
        })),
    });
    let substituted_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            key_commitment: Some(keypair.uncompressed_commitment),
            public_key_bytes: Some(keypair.compressed_public_key),
            ..VerifyingKeyViewOverrides::default()
        })),
    });
    let sig_for_uncomp_commit =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(P256_SIGNATURE_FORM),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(P256_SCHEME_ID),
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    signer_key_commitment: Some(keypair.uncompressed_commitment),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });
    let mut zero_r_bytes = vec![0_u8; MIN_ECDSA_P256_SIGNATURE_BYTES];
    zero_r_bytes[63] = 1_u8;
    let zero_r_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNATURE_FORM),
        view: Some(build_digital_signature_view(
            DigitalSignatureViewOverrides {
                scheme_id: Some(P256_SCHEME_ID),
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                signer_key_commitment: Some(keypair.compressed_commitment),
                signature_bytes: Some(zero_r_bytes),
                ..DigitalSignatureViewOverrides::default()
            },
        )),
    });
    let bad_der_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNATURE_FORM),
        view: Some(build_digital_signature_view(
            DigitalSignatureViewOverrides {
                scheme_id: Some(P256_SCHEME_ID),
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                signer_key_commitment: Some(keypair.compressed_commitment),
                signature_bytes: Some(vec![0x31_u8; 66]),
                ..DigitalSignatureViewOverrides::default()
            },
        )),
    });
    let tampered_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    message_bytes: Some(b"pkg@1.0.0:sha512-crypto-errors-TAMPERED".to_vec()),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
    let invalid_verification_view =
        build_signature_verification_view(SignatureVerificationViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            layer_role: Some(SignatureLayerRole::UpstreamIngestAttestation),
            context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
            verified_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..SignatureVerificationViewOverrides::default()
        });

    let cases = [
        (
            "bad_sec1_vk",
            bad_sec1_vk,
            msg.clone(),
            valid_sig.clone(),
            P256VerifyErrorReason::InvalidVerifyingKeyEncoding,
        ),
        (
            "substituted_commit",
            substituted_vk,
            msg.clone(),
            sig_for_uncomp_commit,
            P256VerifyErrorReason::VerifyingKeyCommitmentMismatch,
        ),
        (
            "zero_r_sig",
            compressed_vk.clone(),
            msg.clone(),
            zero_r_sig,
            P256VerifyErrorReason::InvalidSignatureEncoding,
        ),
        (
            "bad_der_sig",
            compressed_vk.clone(),
            msg,
            bad_der_sig,
            P256VerifyErrorReason::InvalidSignatureEncoding,
        ),
        (
            "tampered_msg",
            compressed_vk,
            tampered_msg,
            valid_sig,
            P256VerifyErrorReason::VerificationFailed,
        ),
    ];

    for (label, vk, target_msg, target_sig, expected_reason) in cases {
        // Act
        let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
            targets: Some(vec![String::from(CONCRETE_TELEMETRY_TARGET)]),
            max_records: Some(32),
        }));
        let outcome = poll_ready(port.verify(
            build_signature_verify_params(SignatureVerifyParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                idempotency_key: Some(stage_key),
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(vk),
                        message: Some(target_msg),
                        signature: Some(target_sig),
                    },
                )),
            }),
        ));
        let telemetry = guard.finish();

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
                        reason: expected_reason.clone(),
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
        if expected_reason == P256VerifyErrorReason::VerificationFailed {
            assert_eq!(telemetry.events.len(), 1);
            assert_eq!(telemetry.events[0].level, tracing::Level::WARN);
            assert_eq!(
                telemetry.events[0].field("reason_kind"),
                Some(P256ErrorKind::VerificationFailed.name()),
            );
        }
    }

    // Act & Assert: VerificationOutputEncode defensive path
    let Err(encode_p256_err) = encode_verification_output(invalid_verification_view) else {
        unreachable!("zero verified_key_commitment must fail output encoding");
    };
    let expected_encode_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::SignatureDeclaration {
                stage: P256VerifyDeclarationStage::VerificationOutputEncode,
                source: SignatureDeclarationError::ZeroPublicKeyCommitment,
            },
        }),
    });
    assert_eq!(*encode_p256_err, expected_encode_err);
} // verify_confines_crypto_point_commitment_encoding_mismatch_and_output_encode_refusals

/// Covers: CR-03, IW-07, LC-13, LC08, BRANCH-VERIFY-SUCCESS
/// Contract: verify succeeds for both 33-byte compressed and 65-byte uncompressed SEC1 verifying keys across all four admitted P256 message forms, emitting signature-byte-free SignatureVerificationProduct preserving explicit IntentNonce and VoucherNonce replay bindings.
/// Arrange: built P256SignatureConcrete, valid P-256 keypair, and signed messages across all four admitted forms under both compressed and uncompressed verifying keys.
/// Act: invoke ISignaturePort::verify for each combination and decode the emitted SignatureVerificationProduct.
/// Assert: every call returns Ok with P256_VERIFICATION_FORM, P256_SCHEME_ID, exact layer_role, context_policy, verified_key_commitment, and explicit replay_binding.
#[test]
fn verify_succeeds_for_compressed_and_uncompressed_keys_across_all_admitted_forms() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let keypair = P256TestKeypair::default_test_keypair();
    let forms = [
        (
            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
            b"chaintorrent.voucher.v1".to_vec(),
            b"voucher-verify-body".to_vec(),
        ),
        (
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            b"chaintorrent.base.intent.v1".to_vec(),
            b"base-intent-verify-body".to_vec(),
        ),
        (
            SignatureMessageFormDescriptor::UpstreamIngestEmptyContext,
            Vec::new(),
            b"@scope/pkg@2.0.0:sha512-ok".to_vec(),
        ),
        (
            SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext,
            b"chaintorrent.ingest.v1".to_vec(),
            b"ingest-ctx-verify-body".to_vec(),
        ),
    ];
    let verification_receipt_params =
        build_signature_verification_receipt_params(SignatureVerificationReceiptParamsOverrides {
            accepted_form: Some(P256_VERIFICATION_FORM),
        });

    for compressed in [true, false] {
        let (public_key_bytes, expected_commitment) = if compressed {
            (
                keypair.compressed_public_key.clone(),
                keypair.compressed_commitment,
            )
        } else {
            (
                keypair.uncompressed_public_key.clone(),
                keypair.uncompressed_commitment,
            )
        };
        let signing_key = build_signing_key_product(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(P256_SIGNING_KEY_FORM),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(P256_SCHEME_ID),
                public_key_commitment: Some(expected_commitment),
                signing_key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor(),
                        ),
                        secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                    },
                )),
                ..SigningKeyViewOverrides::default()
            })),
        });
        let verifying_key = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
            form_descriptor: Some(P256_VERIFYING_KEY_FORM),
            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                scheme_id: Some(P256_SCHEME_ID),
                key_commitment: Some(expected_commitment),
                public_key_bytes: Some(public_key_bytes),
                ..VerifyingKeyViewOverrides::default()
            })),
        });

        for (form, ctx, body) in &forms {
            let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                form_descriptor: Some(*form),
                view: Some(build_signature_message_view(
                    SignatureMessageViewOverrides {
                        layer_role: Some(form.layer_role()),
                        context_policy: Some(form.context_policy()),
                        domain_context: Some(ctx.clone()),
                        message_bytes: Some(body.clone()),
                        ..SignatureMessageViewOverrides::default()
                    },
                )),
            });
            let sig = match poll_ready(port.sign(
                build_signature_sign_params(SignatureSignParamsOverrides {
                    plan_params: Some(build_signature_stage_plan_params(
                        SignatureStagePlanParamsInputOverrides {
                            operation: Some(SignatureOperationKind::Sign),
                            layer_role: Some(form.layer_role()),
                            context_policy: Some(form.context_policy()),
                            ..SignatureStagePlanParamsInputOverrides::default()
                        },
                    )),
                }),
                build_signature_sign_payload(SignatureSignPayloadOverrides {
                    input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                        signing_material: Some(SigningMaterialSlot::Persistent(
                            signing_key.clone(),
                        )),
                        message: Some(msg.clone()),
                    })),
                    ..SignatureSignPayloadOverrides::default()
                }),
            )) {
                Ok(s) => s,
                Err(err) => unreachable!("valid sign failed for {form:?}: {err}"),
            };
            let msg_view = match msg.decode_receipt(build_signature_message_receipt_params(
                SignatureMessageReceiptParamsOverrides {
                    accepted_form: Some(*form),
                },
            )) {
                Ok(v) => v,
                Err(err) => unreachable!("message decode failed: {err}"),
            };

            // Act
            let outcome = poll_ready(port.verify(
                build_signature_verify_params(SignatureVerifyParamsOverrides {
                    plan_params: Some(build_signature_stage_plan_params(
                        SignatureStagePlanParamsInputOverrides {
                            operation: Some(SignatureOperationKind::Verify),
                            layer_role: Some(form.layer_role()),
                            context_policy: Some(form.context_policy()),
                            ..SignatureStagePlanParamsInputOverrides::default()
                        },
                    )),
                }),
                build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                    input: Some(build_signature_verify_input(
                        SignatureVerifyInputOverrides {
                            verifying_key: Some(verifying_key.clone()),
                            message: Some(msg),
                            signature: Some(sig),
                        },
                    )),
                    ..SignatureVerifyPayloadOverrides::default()
                }),
            ));

            // Assert
            let Ok(receipt) = outcome else {
                unreachable!("valid verify failed for compressed={compressed} form={form:?}");
            };
            assert_eq!(
                receipt.form_descriptor(),
                SignatureVerificationFormDescriptor::EcdsaP256,
            );
            let view = match receipt.decode_receipt(verification_receipt_params) {
                Ok(v) => v,
                Err(err) => unreachable!("verification receipt decode failed: {err}"),
            };
            assert_eq!(view.scheme_id, P256_SCHEME_ID);
            assert_eq!(view.layer_role, form.layer_role());
            assert_eq!(view.context_policy, form.context_policy());
            assert_eq!(view.verified_key_commitment, expected_commitment);
            assert_eq!(view.replay_binding, msg_view.replay_binding);
        }
    }
} // verify_succeeds_for_compressed_and_uncompressed_keys_across_all_admitted_forms
