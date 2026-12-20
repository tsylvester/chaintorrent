//! Unit tests proving `ISignaturePort::verify` cross-layer/context-bounds refusal, cryptographic refusal, and deterministic verification success emitting signature-byte-free `SignatureVerificationProduct` with explicit-nonce replay binding for [`super`] (`CR-03`, `E93`).

#![allow(clippy::expect_used)]

use std::pin::pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use entropy_port::call::{EntropyCallDepsOverrides, EntropyMemberMap, build_entropy_call_deps};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
};
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
    build_entropy_port_substitute,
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
use tracing::Level;

use crate::declaration::ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES;
use crate::error::{
    MlDsa87Error, MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, build_ml_dsa_87_error,
};

use super::test::{CapturingSubscriber, poll_immediate};
use super::{
    ML_DSA_87_VERIFY_SPAN_NAME, MlDsa87SignatureConcreteConstructorParamsOverrides,
    MlDsa87SignatureConcreteDepsOverrides, build_ml_dsa_87_contract_keypair_fixtures,
    build_ml_dsa_87_signature_concrete, build_ml_dsa_87_signature_concrete_deps,
};

/// Covers: CR-03, BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED
/// Contract: verify rejects bit-flipped signatures, tampered messages, and altered domain contexts as ValueRefusal with CryptographicVerificationFailed and zero inner entropy-port calls.
/// Arrange: valid ML-DSA-87 signature alongside a bit-flipped signature, a tampered message, and an altered domain context.
/// Act: invoke ISignaturePort::verify on all three negative cases.
/// Assert: each equals the whole expected SignatureError (ValueRefusal, Verify, stage_idempotency_key), downcasts to the whole expected MlDsa87Error (CryptographicVerificationFailed { layer_role: HandshakeAndContent, context_policy: RequiredNonEmpty }), omits "fips204" from Display, and makes zero entropy-port calls during verify.
#[test]
fn verify_refuses_tampered_signature_message_and_context_cryptographically() {
    // Arrange
    let substitute = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_entropy_declaration(
                EntropyDeclarationConstructorParamsOverrides {
                    min_draw_byte_length: Some(ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES),
                    max_draw_byte_length: Some(ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES),
                    ..EntropyDeclarationConstructorParamsOverrides::default()
                },
            )),
            handle_scope: None,
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 0x202 }),
        },
    ));
    let mut members = EntropyMemberMap::new();
    let cloned = Arc::clone(&substitute);
    let handle: Arc<dyn IEntropyPort> = cloned;
    members.insert(EntropyIdentifier::Os, handle);
    let concrete =
        build_ml_dsa_87_signature_concrete(MlDsa87SignatureConcreteConstructorParamsOverrides {
            deps: Some(build_ml_dsa_87_signature_concrete_deps(
                MlDsa87SignatureConcreteDepsOverrides {
                    entropy_deps: Some(build_entropy_call_deps(
                        members,
                        EntropyCallDepsOverrides::default(),
                    )),
                    call_entropy: None,
                },
            )),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        });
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

    let mut sig_view = sig
        .decode_receipt(build_digital_signature_receipt_params(
            DigitalSignatureReceiptParamsOverrides::default(),
        ))
        .expect("decode sig");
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
            "BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED:bit-flipped-signature",
            41_u8,
            msg,
            flipped_sig,
        ),
        (
            "BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED:tampered-message",
            42_u8,
            tampered_msg,
            sig.clone(),
        ),
        (
            "BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED:altered-domain-context",
            43_u8,
            altered_ctx_msg,
            sig,
        ),
    ];

    // Act
    let actual_errors: Vec<_> = crypto_cases
        .into_iter()
        .map(|(case_name, tag, message, signature)| {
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
                            verifying_key: Some(vk.clone()),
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
        assert!(!err.to_string().contains("fips204"), "{case_name}");
        assert_eq!(
            err.downcast_member_source::<MlDsa87Error>(),
            Some(&expected_member),
            "{case_name}"
        );
    }
} // verify_refuses_tampered_signature_message_and_context_cryptographically

/// Covers: CR-03, E93, BRANCH-VERIFY-SUCCESS
/// Contract: verify executes deterministically with zero inner entropy-port calls and emits a signature-byte-free SignatureVerificationProduct inheriting SchemeId, VerifiedKeyCommitment, LayerRole, ContextPolicy, and explicit-nonce ReplayBinding.
/// Arrange: concrete with observed EntropyPortSubstitute, ClaimVoucherAttestation message carrying CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT and VoucherNonce replay binding, and a valid ML-DSA-87 signature.
/// Act: invoke ISignaturePort::verify inside a CapturingSubscriber and decode the emitted SignatureVerificationProduct.
/// Assert: zero entropy-port calls occurred during verify, emitted product carries SignatureVerificationFormDescriptor::MlDsa87 with exact SchemeId, VerifiedKeyCommitment, ClaimVoucherAttestation layer role, RequiredNonEmpty context policy, and explicit VoucherNonce replay binding, and tracing emits one info event inside ML_DSA_87_VERIFY_SPAN_NAME.
#[test]
fn verify_emits_signature_byte_free_verification_receipt_with_explicit_nonce_and_zero_entropy() {
    // Arrange
    let substitute = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_entropy_declaration(
                EntropyDeclarationConstructorParamsOverrides {
                    min_draw_byte_length: Some(ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES),
                    max_draw_byte_length: Some(ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES),
                    ..EntropyDeclarationConstructorParamsOverrides::default()
                },
            )),
            handle_scope: None,
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 0x203 }),
        },
    ));
    let mut members = EntropyMemberMap::new();
    let cloned = Arc::clone(&substitute);
    let handle: Arc<dyn IEntropyPort> = cloned;
    members.insert(EntropyIdentifier::Os, handle);
    let concrete =
        build_ml_dsa_87_signature_concrete(MlDsa87SignatureConcreteConstructorParamsOverrides {
            deps: Some(build_ml_dsa_87_signature_concrete_deps(
                MlDsa87SignatureConcreteDepsOverrides {
                    entropy_deps: Some(build_entropy_call_deps(
                        members,
                        EntropyCallDepsOverrides::default(),
                    )),
                    call_entropy: None,
                },
            )),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        });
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
    let subscriber = CapturingSubscriber::default();

    // Act
    let receipt = tracing::subscriber::with_default(subscriber.clone(), || {
        poll_immediate(pin!(concrete.verify(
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
        .expect("claim voucher verify must succeed")
    });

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
    let trace = subscriber.snapshot();
    assert_eq!(
        trace
            .iter()
            .filter(|r| r.kind == "span" && r.name == ML_DSA_87_VERIFY_SPAN_NAME)
            .count(),
        1
    );
    assert_eq!(
        trace
            .iter()
            .filter(|r| r.kind == "event" && r.level == Level::INFO)
            .count(),
        1
    );
} // verify_emits_signature_byte_free_verification_receipt_with_explicit_nonce_and_zero_entropy

/// Covers: CR-03, BRANCH-VERIFY-CROSS-LAYER-OR-CONTEXT-REFUSED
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
