//! Authoritative NIST ACVP `FIPS 204` `ML-DSA-87` KAT vectors, C2SP Wycheproof `ML-DSA-87` positive and negative edge-case vectors, and `signature-port` reusable producer and consumer contract-runner tests for [`super`] (`CR-03@v2`, `E93`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT, VoucherNonceConstructorParamsOverrides,
    build_voucher_nonce,
};
use protocol_products::key_commitment::KEY_COMMITMENT_DOMAIN_TAG;
use signature_port::call::{
    SignatureCallDepsOverrides, SignatureConsumerContractPayloadOverrides,
    SignatureContractRunnerParamsOverrides, SignatureProducerContractPayloadOverrides,
    build_signature_call_deps, build_signature_consumer_contract_payload,
    build_signature_contract_runner_params, build_signature_producer_contract_payload,
    run_signature_consumer_contract, run_signature_producer_contract,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    DigitalSignatureReceiptParamsOverrides, DigitalSignatureViewOverrides, SignatureContextPolicy,
    SignatureIdentifier, SignatureLayerRole, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureReplayBinding, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor, SigningKeyViewOverrides,
    SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides, VerifyingKeyFormDescriptor,
    VerifyingKeyViewOverrides, build_digital_signature_product,
    build_digital_signature_receipt_params, build_digital_signature_view,
    build_signature_message_product, build_signature_message_view,
    build_signature_stage_plan_params, build_signing_key_product, build_signing_key_view,
    build_verifying_key_product, build_verifying_key_view,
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
use tiny_keccak::{CShake, Hasher};

use crate::declaration::{
    ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES, ML_DSA_87_KEY_COMMITMENT_BYTES,
    ML_DSA_87_MAX_DOMAIN_CONTEXT_BYTES, ML_DSA_87_SCHEME_WIRE_CODE,
    ML_DSA_87_SEED_SIGNING_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTE_LENGTH,
    ML_DSA_87_VERIFYING_KEY_BYTES, MlDsa87Declaration, MlDsa87DeclarationParams,
};
use crate::error::{
    MlDsa87Error, MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, build_ml_dsa_87_error,
};

use super::test::{build_observed_concrete, poll_immediate};
use super::test_vector_fixtures::{
    ACVP_ML_DSA_87_TC52_PK_HEX, ACVP_ML_DSA_87_TC52_SEED_HEX, ACVP_ML_DSA_87_TC52_SK_HEX,
    WYCHEPROOF_ML_DSA_87_G1_PK_HEX, WYCHEPROOF_ML_DSA_87_TC1_MSG, WYCHEPROOF_ML_DSA_87_TC1_SIG_HEX,
    decode_hex,
};
use super::{
    MlDsa87SignatureConcreteConstructorParamsOverrides, build_ml_dsa_87_contract_keypair_fixtures,
    build_ml_dsa_87_signature_concrete,
};

/// Covers: CR-03@v2, E93, BRANCH-SIGN-SEED-KEY-SUCCESS@v3, BRANCH-SIGN-EXPANDED-KEY-SUCCESS@v3, BRANCH-VERIFY-SUCCESS@v3
/// Contract: NIST ACVP FIPS 204 ML-DSA-87 keyGen tcId 52 (seed, pk, sk) binds to its normative NIST SP 800-185 cSHAKE256(X, L=512, N=b"", S=b"CT-KEY-COMMIT-V1") key commitment over X = b"CT-KEY-COMMIT-V1" || u16be(0x0001) || u32be(2592) || pk, and produces identical signatures from Seed and Expanded signing keys under identical injected 32-byte rnd across empty ctx, CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT, and 255-byte max ctx, all verifying cleanly against ACVP tcId 52 pk.
/// Arrange: NIST ACVP tcId 52 32-byte seed, 4,896-byte expanded sk, and 2,592-byte pk with its canonical CT-KEY-COMMIT-V1 cSHAKE256-512 commitment alongside two identically seeded concretes and three messages (empty DID ctx, claim voucher ctx, and 255-byte handshake ctx).
/// Act: compute canonical commitment and independent cSHAKE256-512 cross-check, sign each message using tcId 52 Seed on concrete_a and tcId 52 Expanded on concrete_b, and verify each signature against tcId 52 pk.
/// Assert: decoded ACVP tcId 52 seed, pk, and sk match 32, 2,592, and 4,896 bytes, commitment matches independent NIST SP 800-185 cSHAKE256-512 framing, seed and expanded signatures are byte-for-byte identical under identical injected rnd, each is 4,627 bytes, and all verify Ok against ACVP tcId 52 pk.
#[test]
fn nist_acvp_tc52_seed_and_expanded_keys_sign_identically_and_verify_across_contexts() {
    // Arrange
    let seed_bytes = decode_hex(ACVP_ML_DSA_87_TC52_SEED_HEX);
    let pk_bytes = decode_hex(ACVP_ML_DSA_87_TC52_PK_HEX);
    let sk_bytes = decode_hex(ACVP_ML_DSA_87_TC52_SK_HEX);
    assert_eq!(seed_bytes.len(), ML_DSA_87_SEED_SIGNING_KEY_BYTES);
    assert_eq!(pk_bytes.len(), ML_DSA_87_VERIFYING_KEY_BYTES);
    assert_eq!(sk_bytes.len(), ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES);

    let declaration = MlDsa87Declaration::new(MlDsa87DeclarationParams {});
    let commitment = super::compute_verifying_key_commitment(&declaration, &pk_bytes)
        .expect("ACVP tcId 52 pk computes canonical CT-KEY-COMMIT-V1 commitment");
    let mut manual_preimage = Vec::new();
    manual_preimage.extend_from_slice(KEY_COMMITMENT_DOMAIN_TAG);
    manual_preimage.extend_from_slice(&ML_DSA_87_SCHEME_WIRE_CODE.to_be_bytes());
    manual_preimage.extend_from_slice(
        &u32::try_from(ML_DSA_87_VERIFYING_KEY_BYTES)
            .expect("2,592 fits in u32")
            .to_be_bytes(),
    );
    manual_preimage.extend_from_slice(&pk_bytes);
    let mut manual_cshake = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
    manual_cshake.update(&manual_preimage);
    let mut manual_commitment = [0_u8; ML_DSA_87_KEY_COMMITMENT_BYTES];
    manual_cshake.finalize(&mut manual_commitment);
    assert_eq!(commitment, manual_commitment);
    let seed_sk = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            public_key_commitment: Some(commitment),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: ML_DSA_87_SEED_SIGNING_KEY_BYTES,
                    }),
                    secret_bytes: Some(seed_bytes),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let expanded_sk = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentityExpanded),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            public_key_commitment: Some(commitment),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES,
                    }),
                    secret_bytes: Some(sk_bytes),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let acvp_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::MlDsa87),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            key_commitment: Some(commitment),
            public_key_bytes: Some(pk_bytes),
            ..VerifyingKeyViewOverrides::default()
        })),
    });

    let (_, concrete_a) = build_observed_concrete(Some(0xAC0F_0052));
    let (_, concrete_b) = build_observed_concrete(Some(0xAC0F_0052));

    let empty_ctx_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(SignatureMessageFormDescriptor::DidRfc9964EmptyContext),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                    context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                    domain_context: Some(Vec::new()),
                    replay_binding: Some(SignatureReplayBinding::LayerScopedNoCounter),
                    message_bytes: Some(b"acvp-tc52-empty-context-did-msg".to_vec()),
                },
            )),
        });
    let empty_sign_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let empty_verify_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
            ..SignatureStagePlanParamsInputOverrides::default()
        });

    let voucher_nonce = build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
        replay_mode: None,
        nonce: Some(0x77_u64),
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
                message_bytes: Some(b"acvp-tc52-claim-voucher-msg".to_vec()),
            },
        )),
    });
    let voucher_sign_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let voucher_verify_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
            ..SignatureStagePlanParamsInputOverrides::default()
        });

    let max_ctx_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                domain_context: Some(vec![0x4B_u8; ML_DSA_87_MAX_DOMAIN_CONTEXT_BYTES]),
                message_bytes: Some(b"acvp-tc52-max-255b-context-msg".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
    let max_ctx_sign_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let max_ctx_verify_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            ..SignatureStagePlanParamsInputOverrides::default()
        });

    let vectors = [
        (empty_ctx_msg, empty_sign_plan, empty_verify_plan, 51_u8),
        (voucher_msg, voucher_sign_plan, voucher_verify_plan, 52_u8),
        (max_ctx_msg, max_ctx_sign_plan, max_ctx_verify_plan, 53_u8),
    ];

    // Act
    let outcomes: Vec<_> = vectors
        .into_iter()
        .map(|(msg, sign_plan, verify_plan, tag)| {
            let stage_key =
                build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
                    ..StageIdempotencyKeyConstructorParamsOverrides::default()
                });
            let sig_from_seed = poll_immediate(pin!(concrete_a.sign(
                build_signature_sign_params(SignatureSignParamsOverrides {
                    plan_params: Some(sign_plan.clone()),
                }),
                build_signature_sign_payload(SignatureSignPayloadOverrides {
                    idempotency_key: Some(stage_key),
                    input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                        signing_material: Some(SigningMaterialSlot::Persistent(seed_sk.clone())),
                        message: Some(msg.clone()),
                    })),
                }),
            )))
            .expect("ACVP seed sign must succeed");
            let sig_from_expanded = poll_immediate(pin!(concrete_b.sign(
                build_signature_sign_params(SignatureSignParamsOverrides {
                    plan_params: Some(sign_plan),
                }),
                build_signature_sign_payload(SignatureSignPayloadOverrides {
                    idempotency_key: Some(stage_key),
                    input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                        signing_material: Some(SigningMaterialSlot::Persistent(
                            expanded_sk.clone(),
                        )),
                        message: Some(msg.clone()),
                    })),
                }),
            )))
            .expect("ACVP expanded sign must succeed");
            let verified = poll_immediate(pin!(concrete_a.verify(
                build_signature_verify_params(SignatureVerifyParamsOverrides {
                    plan_params: Some(verify_plan),
                }),
                build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                    idempotency_key: Some(stage_key),
                    input: Some(build_signature_verify_input(
                        SignatureVerifyInputOverrides {
                            verifying_key: Some(acvp_vk.clone()),
                            message: Some(msg),
                            signature: Some(sig_from_seed.clone()),
                        }
                    )),
                }),
            )));
            (sig_from_seed, sig_from_expanded, verified)
        })
        .collect();

    // Assert
    for (sig_from_seed, sig_from_expanded, verified) in outcomes {
        assert_eq!(sig_from_seed, sig_from_expanded);
        let sig_view = sig_from_seed
            .decode_receipt(build_digital_signature_receipt_params(
                DigitalSignatureReceiptParamsOverrides::default(),
            ))
            .expect("decode sig");
        assert_eq!(
            sig_view.signature_bytes.len(),
            ML_DSA_87_SIGNATURE_BYTE_LENGTH
        );
        assert!(verified.is_ok(), "ACVP tcId 52 signature must verify Ok");
    }
} // nist_acvp_tc52_seed_and_expanded_keys_sign_identically_and_verify_across_contexts

/// Covers: CR-03@v2, BRANCH-VERIFY-SUCCESS@v3, BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED@v3
/// Contract: C2SP Wycheproof ML-DSA-87 tcId 1 verifies Ok with empty context under its canonical CT-KEY-COMMIT-V1 commitment, while Wycheproof negative mutations (InvalidHintsEncoding non-zero trailing hint and omega>75 overflow, InfinityNormViolation out-of-range z, ModifiedSignature c_tilde flip, tampered pk carrying its own valid CT-KEY-COMMIT-V1 commitment, and tampered msg) all fail closed as CryptographicVerificationFailed.
/// Arrange: Wycheproof Group 1 2,592-byte pk with its canonical CT-KEY-COMMIT-V1 commitment, tcId 1 "Hello world" message, and valid 4,627-byte signature alongside six Wycheproof negative mutations.
/// Act: invoke ISignaturePort::verify on the valid Wycheproof tcId 1 vector and each negative mutation.
/// Assert: decoded Wycheproof pk and signature match 2,592 and 4,627 bytes, valid tcId 1 resolves Ok, and all six negative Wycheproof mutations equal the whole expected outer SignatureError (ValueRefusal) and downcast to the whole expected MlDsa87Error carrying CryptographicVerificationFailed.
#[test]
fn wycheproof_ml_dsa_87_positive_and_negative_edge_case_vectors() {
    // Arrange
    let concrete = build_ml_dsa_87_signature_concrete(
        MlDsa87SignatureConcreteConstructorParamsOverrides::default(),
    );
    let declaration = MlDsa87Declaration::new(MlDsa87DeclarationParams {});
    let pk_bytes = decode_hex(WYCHEPROOF_ML_DSA_87_G1_PK_HEX);
    let sig_bytes = decode_hex(WYCHEPROOF_ML_DSA_87_TC1_SIG_HEX);
    assert_eq!(pk_bytes.len(), ML_DSA_87_VERIFYING_KEY_BYTES);
    assert_eq!(sig_bytes.len(), ML_DSA_87_SIGNATURE_BYTE_LENGTH);

    let commitment = super::compute_verifying_key_commitment(&declaration, &pk_bytes)
        .expect("Wycheproof G1 pk computes canonical CT-KEY-COMMIT-V1 commitment");
    let verify_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
        ..SignatureStagePlanParamsInputOverrides::default()
    });

    let valid_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::MlDsa87),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            key_commitment: Some(commitment),
            public_key_bytes: Some(pk_bytes.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
    });
    let valid_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::DidRfc9964EmptyContext),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                domain_context: Some(Vec::new()),
                replay_binding: Some(SignatureReplayBinding::LayerScopedNoCounter),
                message_bytes: Some(WYCHEPROOF_ML_DSA_87_TC1_MSG.to_vec()),
            },
        )),
    });
    let valid_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
        view: Some(build_digital_signature_view(
            DigitalSignatureViewOverrides {
                layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                signer_key_commitment: Some(commitment),
                signature_bytes: Some(sig_bytes.clone()),
                ..DigitalSignatureViewOverrides::default()
            },
        )),
    });

    // Negative 1: InvalidHintsEncoding (non-zero unused hint slot inside trailing hint region)
    let mut bad_hint_nonzero = sig_bytes.clone();
    bad_hint_nonzero[ML_DSA_87_SIGNATURE_BYTE_LENGTH - 15] = 0x01;
    // Negative 2: InvalidHintsEncoding (omega > 75 overflow at final cumulative count byte)
    let mut bad_hint_overflow = sig_bytes.clone();
    bad_hint_overflow[ML_DSA_87_SIGNATURE_BYTE_LENGTH - 1] = 76;
    // Negative 3: InfinityNormViolation (corrupt z coefficient region bytes 64..4544)
    let mut bad_z_norm = sig_bytes.clone();
    for slot in &mut bad_z_norm[64..74] {
        *slot = 0xFF;
    }
    // Negative 4: ModifiedSignature (c_tilde bit flip in bytes 0..64)
    let mut bad_c_tilde = sig_bytes.clone();
    bad_c_tilde[0] ^= 0x80;
    // Negative 5: tampered public key carrying its own valid CT-KEY-COMMIT-V1 commitment
    let mut tampered_pk = pk_bytes;
    tampered_pk[32] ^= 0x01;
    let tampered_pk_commitment =
        super::compute_verifying_key_commitment(&declaration, &tampered_pk)
            .expect("tampered pk computes canonical CT-KEY-COMMIT-V1 commitment");

    let mut negatives: Vec<_> = [bad_hint_nonzero, bad_hint_overflow, bad_z_norm, bad_c_tilde]
        .into_iter()
        .map(|corrupt_sig_bytes| {
            (
                valid_vk.clone(),
                valid_msg.clone(),
                build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
                    form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
                    view: Some(build_digital_signature_view(
                        DigitalSignatureViewOverrides {
                            layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                            context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                            signer_key_commitment: Some(commitment),
                            signature_bytes: Some(corrupt_sig_bytes),
                            ..DigitalSignatureViewOverrides::default()
                        },
                    )),
                }),
            )
        })
        .collect();
    negatives.push((
        build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
            form_descriptor: Some(VerifyingKeyFormDescriptor::MlDsa87),
            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                key_commitment: Some(tampered_pk_commitment),
                public_key_bytes: Some(tampered_pk),
                ..VerifyingKeyViewOverrides::default()
            })),
        }),
        valid_msg.clone(),
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                    context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                    signer_key_commitment: Some(tampered_pk_commitment),
                    signature_bytes: Some(sig_bytes),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        }),
    ));
    negatives.push((
        valid_vk.clone(),
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(SignatureMessageFormDescriptor::DidRfc9964EmptyContext),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(SignatureLayerRole::DidRfc9964Profile),
                    context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                    domain_context: Some(Vec::new()),
                    replay_binding: Some(SignatureReplayBinding::LayerScopedNoCounter),
                    message_bytes: Some(b"Hello world!".to_vec()),
                },
            )),
        }),
        valid_sig.clone(),
    ));

    // Act
    let valid_result = poll_immediate(pin!(concrete.verify(
        build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(verify_plan.clone()),
        }),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            idempotency_key: None,
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(valid_vk),
                    message: Some(valid_msg),
                    signature: Some(valid_sig),
                }
            )),
        }),
    )));
    let negative_results: Vec<_> = negatives
        .into_iter()
        .enumerate()
        .map(|(idx, (vk, msg, sig))| {
            let tag = 61_u8.wrapping_add(
                u8::try_from(idx).expect("Wycheproof negative case index fits in u8"),
            );
            let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            });
            let outcome = poll_immediate(pin!(concrete.verify(
                build_signature_verify_params(SignatureVerifyParamsOverrides {
                    plan_params: Some(verify_plan.clone()),
                }),
                build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                    idempotency_key: Some(key),
                    input: Some(build_signature_verify_input(
                        SignatureVerifyInputOverrides {
                            verifying_key: Some(vk),
                            message: Some(msg),
                            signature: Some(sig),
                        }
                    )),
                }),
            )));
            (key, outcome)
        })
        .collect();

    // Assert
    assert!(valid_result.is_ok(), "Wycheproof tcId 1 must verify Ok");
    for (key, outcome) in negative_results {
        let err =
            outcome.expect_err("Wycheproof negative vector must fail cryptographic verification");
        let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::CryptographicVerificationFailed {
                layer_role: SignatureLayerRole::DidRfc9964Profile,
                context_policy: SignatureContextPolicy::EmptyExternalStandard,
            }),
        });
        let expected_outer = SignatureError::new(build_signature_error_params(
            SignatureErrorParamsOverrides {
                member_identifier: None,
                stage_idempotency_key: Some(Some(key)),
                classification: Some(SignatureErrorClassification::Verify {
                    disposition: SignatureDisposition::ValueRefusal,
                    cause: SignatureVerifyCause::MemberSource(Box::new(build_ml_dsa_87_error(
                        MlDsa87ErrorParamsOverrides {
                            reason: Some(MlDsa87ErrorReason::CryptographicVerificationFailed {
                                layer_role: SignatureLayerRole::DidRfc9964Profile,
                                context_policy: SignatureContextPolicy::EmptyExternalStandard,
                            }),
                        },
                    ))),
                }),
            },
        ));
        assert_eq!(err, expected_outer);
        assert_eq!(
            err.downcast_member_source::<MlDsa87Error>(),
            Some(&expected_member)
        );
    }
} // wycheproof_ml_dsa_87_positive_and_negative_edge_case_vectors

/// Covers: CR-03@v2, E93, BRANCH-SIGN-SEED-KEY-SUCCESS@v3, BRANCH-SIGN-EXPANDED-KEY-SUCCESS@v3, BRANCH-VERIFY-SUCCESS@v3, BRANCH-SIGN-PRE-DECODE-RECEIPT-FORM-REFUSED@v3, BRANCH-SIGN-RECEIPT-DECODE-FAILED@v2, BRANCH-SIGN-POST-DECODE-PROVENANCE-REFUSED@v2, BRANCH-SIGN-DOMAIN-CONTEXT-BOUNDS-REFUSED@v2, BRANCH-VERIFY-PRE-DECODE-RECEIPT-FORM-REFUSED@v3, BRANCH-VERIFY-RECEIPT-DECODE-FAILED@v2, BRANCH-VERIFY-POST-DECODE-PROVENANCE-REFUSED@v2, BRANCH-VERIFY-CROSS-LAYER-OR-CONTEXT-REFUSED@v2, BRANCH-VERIFY-CRYPTOGRAPHIC-REFUSED@v3
/// Contract: MlDsa87SignatureConcrete passes both reusable signature-port producer and consumer contract runners across all four accepted ML-DSA-87 signing-key forms and all seven accepted message forms.
/// Arrange: MlDsa87SignatureConcrete registered under SignatureIdentifier::MlDsa87 in SignatureCallDeps, build_ml_dsa_87_contract_keypair_fixtures(), and bounded deterministic SignatureContractRunnerParams.
/// Act: invoke run_signature_producer_contract and run_signature_consumer_contract over MlDsa87SignatureConcrete.
/// Assert: both contract runners resolve Ok with positive verified_sign_outputs, verified_verification_receipts, verified_accepted_cases, verified_unaccepted_descriptor_refusals, verified_bound_checks, and verified_malformed_and_invalid_refusals counts.
#[test]
fn concrete_passes_signature_port_producer_and_consumer_contract_runners() {
    // Arrange
    let concrete = Arc::new(build_ml_dsa_87_signature_concrete(
        MlDsa87SignatureConcreteConstructorParamsOverrides::default(),
    ));
    let declaration = concrete.family_declaration().clone();
    let mut members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
    let cloned = Arc::clone(&concrete);
    let handle: Arc<dyn ISignaturePort> = cloned;
    members.insert(SignatureIdentifier::MlDsa87, handle);
    let deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(members),
    });
    let keypair_fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let runner_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(declaration),
            proptest_cases_per_form: Some(2),
            deterministic_seed: Some([0x87_u8; 32]),
        });

    // Act
    let producer_outcome = poll_immediate(pin!(run_signature_producer_contract(
        &deps,
        runner_params.clone(),
        build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
            keypair_fixtures: Some(keypair_fixtures.clone()),
            regression_cases: None,
        }),
    )))
    .expect("producer contract runner must pass");
    let consumer_outcome = poll_immediate(pin!(run_signature_consumer_contract(
        &deps,
        runner_params,
        build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
            keypair_fixtures: Some(keypair_fixtures),
            regression_cases: None,
        }),
    )))
    .expect("consumer contract runner must pass");

    // Assert
    assert!(producer_outcome.verified_sign_outputs > 0);
    assert!(producer_outcome.verified_verification_receipts > 0);
    assert!(consumer_outcome.verified_accepted_cases > 0);
    assert!(consumer_outcome.verified_unaccepted_descriptor_refusals > 0);
    assert!(consumer_outcome.verified_bound_checks > 0);
    assert!(consumer_outcome.verified_malformed_and_invalid_refusals > 0);
} // concrete_passes_signature_port_producer_and_consumer_contract_runners
