//! Unit tests proving `ISignaturePort::verify` cross-layer/context-bounds refusal, cryptographic refusal, and deterministic verification success emitting signature-byte-free `SignatureVerificationProduct` with explicit-nonce replay binding and `telemetry_capture::capture::arm` assertions for [`super`] (`CR-03@v2`, `E93`).

#![allow(clippy::expect_used)]

use std::pin::pin;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::intent_and_voucher_forms::{
    CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT, VoucherNonceConstructorParamsOverrides,
    build_voucher_nonce,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    DigitalSignatureReceiptParamsOverrides, DigitalSignatureViewOverrides,
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureContextPolicy, SignatureLayerRole,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageViewOverrides, SignatureOperationKind, SignatureReplayBinding,
    SignatureStagePlanParamsInputOverrides, SignatureVerificationFormDescriptor,
    SignatureVerificationReceiptParamsOverrides, SigningKeyFormDescriptor, SigningKeyProduct,
    SigningMaterialSlot, VerifyingKeyReceiptParamsOverrides, build_digital_signature_product,
    build_digital_signature_receipt_params, build_digital_signature_view,
    build_signature_byte_width_bounds, build_signature_message_product,
    build_signature_message_view, build_signature_stage_plan_params,
    build_signature_verification_receipt_params, build_verifying_key_receipt_params,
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
use tracing::Level;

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

/// Covers: CR-03@v2, BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED@v2
/// Contract: verify rejects bit-flipped signatures, tampered messages, altered domain contexts, and wrong verifying keys carrying their own valid CT-KEY-COMMIT-V1 commitment as ValueRefusal with CryptographicVerificationFailed and zero inner entropy-port calls.
/// Arrange: valid ML-DSA-87 signature alongside a bit-flipped signature, a tampered message, an altered domain context, and a distinct PqAnchorSeed verifying key carrying its own valid CT-KEY-COMMIT-V1 commitment paired with a signature carrying that key's commitment.
/// Act: invoke ISignaturePort::verify on all four negative cases.
/// Assert: each equals the whole expected SignatureError (ValueRefusal, Verify, stage_idempotency_key), downcasts to the whole expected MlDsa87Error (CryptographicVerificationFailed { layer_role: HandshakeAndContent, context_policy: RequiredNonEmpty }), omits "fips204", "tiny-keccak", and "tiny_keccak" from Display, and makes zero entropy-port calls during verify.
#[test]
fn verify_refuses_tampered_signature_message_and_context_cryptographically() {
    // Arrange
    let (substitute, concrete) = build_observed_concrete(Some(0x202));
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                domain_context: Some(b"chaintorrent.handshake.v1".to_vec()),
                message_bytes: Some(b"original-transcript".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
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

    let other_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87PqAnchorSeed)
        .expect("pq anchor seed fixture");
    let other_vk = other_fixture.verifying_key.clone();
    let other_vk_view = other_vk
        .decode_receipt(build_verifying_key_receipt_params(
            VerifyingKeyReceiptParamsOverrides::default(),
        ))
        .expect("decode other vk");

    let mut sig_view = sig
        .decode_receipt(build_digital_signature_receipt_params(
            DigitalSignatureReceiptParamsOverrides::default(),
        ))
        .expect("decode sig");
    let mut wrong_key_sig_view = sig_view.clone();
    wrong_key_sig_view.signer_key_commitment = other_vk_view.key_commitment;
    let wrong_key_sig =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
            view: Some(wrong_key_sig_view),
        });
    sig_view.signature_bytes[0] ^= 0x01;
    let flipped_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
        view: Some(sig_view),
    });
    let tampered_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    domain_context: Some(b"chaintorrent.handshake.v1".to_vec()),
                    message_bytes: Some(b"tampered-transcript".to_vec()),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
    let altered_ctx_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    domain_context: Some(b"chaintorrent.handshake.v2".to_vec()),
                    message_bytes: Some(b"original-transcript".to_vec()),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
    let crypto_cases = [
        (
            "BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED@v2:bit-flipped-signature",
            41_u8,
            vk.clone(),
            msg.clone(),
            flipped_sig,
        ),
        (
            "BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED@v2:tampered-message",
            42_u8,
            vk.clone(),
            tampered_msg,
            sig.clone(),
        ),
        (
            "BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED@v2:altered-domain-context",
            43_u8,
            vk,
            altered_ctx_msg,
            sig,
        ),
        (
            "BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED@v2:wrong-verifying-key-valid-commitment",
            44_u8,
            other_vk,
            msg,
            wrong_key_sig,
        ),
    ];

    // Act
    let actual_errors: Vec<_> = crypto_cases
        .into_iter()
        .map(|(case_name, tag, verifying_key, message, signature)| {
            let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            });
            let err = poll_immediate(pin!(concrete.verify(
                build_signature_verify_params(SignatureVerifyParamsOverrides::default()),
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
            (case_name, key, err)
        })
        .collect();

    // Assert
    assert_eq!(
        substitute.snapshot().expect("snapshot").total_call_count,
        calls_before_verify
    );
    for (case_name, key, err) in actual_errors {
        let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::CryptographicVerificationFailed {
                layer_role: SignatureLayerRole::HandshakeAndContent,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
            }),
        });
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(MlDsa87ErrorReason::CryptographicVerificationFailed {
                        layer_role: SignatureLayerRole::HandshakeAndContent,
                        context_policy: SignatureContextPolicy::RequiredNonEmpty,
                    }),
                }),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        assert_eq!(err, expected_outer, "{case_name}");
        let rendered = err.to_string();
        assert!(!rendered.contains("fips204"), "{case_name}");
        assert!(!rendered.contains("tiny-keccak"), "{case_name}");
        assert!(!rendered.contains("tiny_keccak"), "{case_name}");
        assert_eq!(
            err.downcast_member_source::<MlDsa87Error>(),
            Some(&expected_member),
            "{case_name}"
        );
    }
} // verify_refuses_tampered_signature_message_and_context_cryptographically

/// Covers: CR-03@v2, E93, BRANCH-VERIFY-SUCCESS@v2
/// Contract: verify checks CT-KEY-COMMIT-V1 cSHAKE256-512 key-commitment binding, executes deterministically with zero inner entropy-port calls, emits a signature-byte-free SignatureVerificationProduct inheriting SchemeId, VerifiedKeyCommitment, LayerRole, ContextPolicy, and explicit-nonce ReplayBinding, and records one info event inside ML_DSA_87_VERIFY_SPAN_NAME captured solely via telemetry_capture::capture::arm.
/// Arrange: concrete with observed EntropyPortSubstitute, ClaimVoucherAttestation message carrying CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT and VoucherNonce replay binding, and a valid ML-DSA-87 signature.
/// Act: arm telemetry_capture::capture::arm targeting CONCRETE_TELEMETRY_TARGET, invoke ISignaturePort::verify, finish capture, and decode the emitted SignatureVerificationProduct.
/// Assert: zero entropy-port calls occurred during verify, emitted product carries SignatureVerificationFormDescriptor::MlDsa87 with exact SchemeId, VerifiedKeyCommitment, ClaimVoucherAttestation layer role, RequiredNonEmpty context policy, and explicit VoucherNonce replay binding, and captured telemetry holds one ML_DSA_87_VERIFY_SPAN_NAME span with one parent-linked secret-free info event.
#[test]
fn verify_emits_signature_byte_free_verification_receipt_with_explicit_nonce_and_zero_entropy() {
    // Arrange
    let (substitute, concrete) = build_observed_concrete(Some(0x203));
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let voucher_nonce = build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
        replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
        nonce: Some(0x5A_u64),
    });
    let voucher_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
                domain_context: Some(CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT.to_vec()),
                replay_binding: Some(SignatureReplayBinding::ExplicitVoucherIdentifier(
                    voucher_nonce,
                )),
                message_bytes: Some(b"claim-voucher-transcript-v1".to_vec()),
            },
        )),
    });
    let sign_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let verify_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let vk = seed_fixture.verifying_key.clone();
    let sig = poll_immediate(pin!(
        concrete.sign(
            build_signature_sign_params(SignatureSignParamsOverrides {
                plan_params: Some(sign_plan),
            }),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                idempotency_key: None,
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::Persistent(
                        SigningKeyProduct::try_new(seed_fixture.signing_key_params.clone())
                            .expect("sk"),
                    )),
                    message: Some(voucher_msg.clone()),
                })),
            }),
        )
    ))
    .expect("fixture sign must succeed");
    let vk_view = vk
        .decode_receipt(build_verifying_key_receipt_params(
            VerifyingKeyReceiptParamsOverrides::default(),
        ))
        .expect("decode vk");
    let calls_before_verify = substitute.snapshot().expect("snapshot").total_call_count;

    // Act
    let capture_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![CONCRETE_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(8),
    }));
    let receipt = poll_immediate(pin!(concrete.verify(
        build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(verify_plan),
        }),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            idempotency_key: None,
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(vk),
                    message: Some(voucher_msg),
                    signature: Some(sig),
                }
            )),
        }),
    )))
    .expect("claim voucher verify must succeed");
    let captured = capture_guard.finish();

    // Assert
    assert_eq!(
        substitute.snapshot().expect("snapshot").total_call_count,
        calls_before_verify
    );
    assert_eq!(
        receipt.form_descriptor(),
        SignatureVerificationFormDescriptor::MlDsa87
    );
    let view = receipt
        .decode_receipt(build_signature_verification_receipt_params(
            SignatureVerificationReceiptParamsOverrides::default(),
        ))
        .expect("decode verification receipt");
    assert_eq!(view.scheme_id, SignatureSchemeId::MlDsa87);
    assert_eq!(view.layer_role, SignatureLayerRole::ClaimVoucherAttestation);
    assert_eq!(
        view.context_policy,
        SignatureContextPolicy::RequiredNonEmpty
    );
    assert_eq!(view.verified_key_commitment, vk_view.key_commitment);
    assert_eq!(
        view.replay_binding,
        SignatureReplayBinding::ExplicitVoucherIdentifier(voucher_nonce)
    );
    assert_eq!(captured.spans.len(), 1);
    assert_eq!(captured.events.len(), 1);
    let span = &captured.spans[0];
    let event = &captured.events[0];
    assert_eq!(span.name, ML_DSA_87_VERIFY_SPAN_NAME);
    assert_eq!(span.level, Level::INFO);
    assert!(span.enter_count >= 1);
    assert_eq!(span.enter_count, span.exit_count);
    assert_eq!(event.level, Level::INFO);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(event.field("outcome"), Some("ok"));
    assert_eq!(
        event.field("emitted_form"),
        Some(SignatureVerificationFormDescriptor::MlDsa87.name())
    );
    assert_telemetry_secret_and_vendor_free(&captured, &[]);
} // verify_emits_signature_byte_free_verification_receipt_with_explicit_nonce_and_zero_entropy

/// Covers: CR-03@v2, BRANCH-VERIFY-CROSS-LAYER-OR-CONTEXT-REFUSED
/// Contract: verify refuses cross-layer signature substitution (ClaimVoucherAttestation and DidRfc9964Profile) and domain contexts below or above declared_context_bounds ahead of cryptographic verification.
/// Arrange: valid ML-DSA-87 HandshakeAndContent signature alongside ClaimVoucherAttestation and DidRfc9964Profile cross-layer signatures built with build_digital_signature_view and a Verify plan narrowing declared_context_bounds to 16..=32 bytes against 5-byte and 40-byte contexts.
/// Act: invoke ISignaturePort::verify on all four cases.
/// Assert: all four equal their whole expected outer SignatureError (ValueRefusal) and downcast to the whole expected MlDsa87Error (DisallowedLayerRole for ClaimVoucherAttestation / DidRfc9964Profile, and DomainContextLengthOutOfBounds for actual_bytes 5 and 40).
#[test]
fn verify_refuses_cross_layer_substitution_cross_policy_and_out_of_bounds_context() {
    // Arrange
    let concrete = build_ml_dsa_87_signature_concrete(Default::default());
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                domain_context: Some(b"short".to_vec()),
                ..Default::default()
            },
        )),
    });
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
    let sig_view = sig
        .decode_receipt(build_digital_signature_receipt_params(Default::default()))
        .expect("decode sig");
    let cross_layer_sig =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                    signer_key_commitment: Some(sig_view.signer_key_commitment),
                    signature_bytes: Some(sig_view.signature_bytes.clone()),
                    ..Default::default()
                },
            )),
        });
    let cross_did_policy_sig =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                    context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                    signer_key_commitment: Some(sig_view.signer_key_commitment),
                    signature_bytes: Some(sig_view.signature_bytes),
                    ..Default::default()
                },
            )),
        });
    let long_ctx_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    domain_context: Some(vec![0x4C_u8; 40]),
                    ..Default::default()
                },
            )),
        });
    let narrow_verify_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            declared_context_bounds: Some(build_signature_byte_width_bounds(
                SignatureByteWidthBoundsConstructorParamsOverrides {
                    min_bytes: Some(16),
                    max_bytes: Some(32),
                },
            )),
            ..Default::default()
        });
    let make_voucher_layer: fn() -> MlDsa87ErrorReason =
        || MlDsa87ErrorReason::DisallowedLayerRole {
            layer_role: SignatureLayerRole::ClaimVoucherAttestation,
        };
    let make_did_layer: fn() -> MlDsa87ErrorReason = || MlDsa87ErrorReason::DisallowedLayerRole {
        layer_role: SignatureLayerRole::DidRfc9964Profile,
    };
    let make_below_bounds: fn() -> MlDsa87ErrorReason =
        || MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            actual_bytes: 5,
        };
    let make_above_bounds: fn() -> MlDsa87ErrorReason =
        || MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            actual_bytes: 40,
        };
    let cross_cases = [
        (
            "BRANCH-VERIFY-CROSS-LAYER-OR-CONTEXT-REFUSED:claim-voucher-layer",
            38_u8,
            None,
            msg.clone(),
            cross_layer_sig,
            make_voucher_layer,
        ),
        (
            "BRANCH-VERIFY-CROSS-LAYER-OR-CONTEXT-REFUSED:did-empty-policy-layer",
            39_u8,
            None,
            msg.clone(),
            cross_did_policy_sig,
            make_did_layer,
        ),
        (
            "BRANCH-VERIFY-CROSS-LAYER-OR-CONTEXT-REFUSED:below-context-bounds",
            40_u8,
            Some(narrow_verify_plan.clone()),
            msg,
            sig.clone(),
            make_below_bounds,
        ),
        (
            "BRANCH-VERIFY-CROSS-LAYER-OR-CONTEXT-REFUSED:above-context-bounds",
            45_u8,
            Some(narrow_verify_plan),
            long_ctx_msg,
            sig,
            make_above_bounds,
        ),
    ];

    for (case_name, tag, plan_override, message, signature, make_reason) in cross_cases {
        let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
        let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(make_reason()),
        });
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(make_reason()),
                }),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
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
                        verifying_key: Some(vk.clone()),
                        message: Some(message),
                        signature: Some(signature),
                    },
                )),
            }),
        )))
        .expect_err(case_name);

        // Assert
        assert_eq!(err, expected_outer, "{case_name}");
        assert_eq!(
            err.downcast_member_source::<MlDsa87Error>(),
            Some(&expected_member),
            "{case_name}"
        );
    }
} // verify_refuses_cross_layer_substitution_cross_policy_and_out_of_bounds_context
