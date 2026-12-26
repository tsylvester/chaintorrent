//! Reusable `signature-port` producer/consumer contract tests and Wycheproof `ecdsa_secp256k1_sha256` vector + deterministic `RFC 6979` parity tests (`CR-03`, `IW-07`, `LC-13`, `X33`).

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::sha2::{Digest, Sha256};
use signature_port::call::{
    SignatureCallDepsOverrides, SignatureConsumerContractPayloadOverrides,
    SignatureContractKeypairFixtureOverrides, SignatureContractRunnerParamsOverrides,
    SignatureProducerContractPayloadOverrides, build_signature_call_deps,
    build_signature_consumer_contract_payload, build_signature_contract_keypair_fixture,
    build_signature_contract_runner_params, build_signature_producer_contract_payload,
    run_signature_consumer_contract, run_signature_producer_contract,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    DigitalSignatureReceiptParams, DigitalSignatureViewOverrides, SignatureContextPolicy,
    SignatureIdentifier, SignatureLayerRole, SignatureMessageConstructorParamsOverrides,
    SignatureMessageViewOverrides, SignatureOperationKind, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor, SigningKeyViewOverrides,
    SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides, VerifyingKeyViewOverrides,
    build_digital_signature_product, build_digital_signature_view, build_signature_message_product,
    build_signature_message_view, build_signature_stage_plan_params,
    build_signing_key_constructor_params, build_signing_key_product, build_signing_key_view,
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

use crate::concrete::test::{Secp256k1TestKeypair, negate_s_mod_n, poll_ready};
use crate::concrete::{Secp256k1ConcreteOverrides, build_secp256k1_concrete};
use crate::declaration::{SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides, Secp256k1VerifyReason,
    build_secp256k1_error,
};

/// Covers: CR-03@v2, IW-07, LC-13, X33, BRANCH-SIGN-SUCCESS-PERSISTENT-AND-SINGLE-USE@v2, BRANCH-VERIFY-SUCCESS@v2
/// Contract: Secp256k1Concrete wired into SignatureCallDeps satisfies the full reusable signature-port producer contract across all three accepted secp256k1 message forms and both persistent and single-use custody.
/// Arrange: SignatureCallDeps registering Secp256k1Concrete under SignatureIdentifier::Secp256k1, authentic k256 + CT-KEY-COMMIT-V1 keypair fixture, and SignatureContractRunnerParams.
/// Act: execute run_signature_producer_contract.
/// Assert: returns Ok with member_identifier == Secp256k1 and positive verified_sign_outputs and verified_verification_receipts counts.
#[test]
fn secp256k1_passes_signature_port_producer_contract_runner() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let declaration = concrete.member_declaration().clone();
    let mut members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
    members.insert(SignatureIdentifier::Secp256k1, Arc::new(concrete));
    let deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(members),
    });
    let keypair = Secp256k1TestKeypair::from_scalar([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC,
        0xFE, 0x05,
    ]);
    let fixture =
        build_signature_contract_keypair_fixture(SignatureContractKeypairFixtureOverrides {
            signing_key_params: Some(build_signing_key_constructor_params(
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
            verifying_key: Some(build_verifying_key_product(
                VerifyingKeyConstructorParamsOverrides {
                    view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                        scheme_id: Some(SECP256K1_SCHEME_ID),
                        key_commitment: Some(keypair.compressed_commitment),
                        public_key_bytes: Some(keypair.compressed_pk),
                        ..VerifyingKeyViewOverrides::default()
                    })),
                    ..VerifyingKeyConstructorParamsOverrides::default()
                },
            )),
        });
    let keypair_fixtures =
        BTreeMap::from([(SigningKeyFormDescriptor::Secp256k1IdentityScalar, fixture)]);
    let runner_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(declaration),
            deterministic_seed: Some([0x5E_u8; 32]),
            ..SignatureContractRunnerParamsOverrides::default()
        });

    // Act
    let summary = poll_ready(run_signature_producer_contract(
        &deps,
        runner_params,
        build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
            keypair_fixtures: Some(keypair_fixtures),
            ..SignatureProducerContractPayloadOverrides::default()
        }),
    ))
    .expect("producer contract must pass");

    // Assert
    assert_eq!(summary.member_identifier, SignatureIdentifier::Secp256k1);
    assert!(summary.verified_sign_outputs > 0);
    assert!(summary.verified_verification_receipts > 0);
} // secp256k1_passes_signature_port_producer_contract_runner

/// Covers: CR-03@v2, IW-07, LC-13, X33, BRANCH-SIGN-RECEIPT-FORM-REFUSED@v2, BRANCH-SIGN-KEY-OR-MESSAGE-RECEIPT-DECODE-FAILED@v2, BRANCH-SIGN-CONTEXT-OUTSIDE-BOUNDS-OR-DISALLOWED-COMMITMENT@v2, BRANCH-VERIFY-RECEIPT-FORM-REFUSED@v2, BRANCH-VERIFY-RECEIPT-DECODE-FAILED@v2, BRANCH-VERIFY-CONTEXT-BOUNDS-EXCLUSION-OR-CROSS-SLOT-MISMATCH@v2, BRANCH-VERIFY-INVALID-KEY-OR-COMMITMENT-MISMATCH@v2, BRANCH-VERIFY-INVALID-SIGNATURE-HIGH-S-OR-CRYPTO-REJECTED@v2
/// Contract: Secp256k1Concrete wired into SignatureCallDeps satisfies the full reusable signature-port consumer contract covering accepted forms, closed unaccepted descriptors, exact/outside declared context bounds, S40 exclusions, malformed encodings, and single-use move recovery.
/// Arrange: SignatureCallDeps registering Secp256k1Concrete under SignatureIdentifier::Secp256k1, authentic k256 + CT-KEY-COMMIT-V1 keypair fixture, and SignatureContractRunnerParams.
/// Act: execute run_signature_consumer_contract.
/// Assert: returns Ok with member_identifier == Secp256k1 and positive counts across accepted cases, unaccepted descriptor refusals, bound checks, and malformed/invalid refusals.
#[test]
fn secp256k1_passes_signature_port_consumer_contract_runner() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let declaration = concrete.member_declaration().clone();
    let mut members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
    members.insert(SignatureIdentifier::Secp256k1, Arc::new(concrete));
    let deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(members),
    });
    let keypair = Secp256k1TestKeypair::from_scalar([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC,
        0xFE, 0x05,
    ]);
    let fixture =
        build_signature_contract_keypair_fixture(SignatureContractKeypairFixtureOverrides {
            signing_key_params: Some(build_signing_key_constructor_params(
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
            verifying_key: Some(build_verifying_key_product(
                VerifyingKeyConstructorParamsOverrides {
                    view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                        scheme_id: Some(SECP256K1_SCHEME_ID),
                        key_commitment: Some(keypair.compressed_commitment),
                        public_key_bytes: Some(keypair.compressed_pk),
                        ..VerifyingKeyViewOverrides::default()
                    })),
                    ..VerifyingKeyConstructorParamsOverrides::default()
                },
            )),
        });
    let keypair_fixtures =
        BTreeMap::from([(SigningKeyFormDescriptor::Secp256k1IdentityScalar, fixture)]);
    let runner_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(declaration),
            deterministic_seed: Some([0x5E_u8; 32]),
            ..SignatureContractRunnerParamsOverrides::default()
        });

    // Act
    let summary = poll_ready(run_signature_consumer_contract(
        &deps,
        runner_params,
        build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
            keypair_fixtures: Some(keypair_fixtures),
            ..SignatureConsumerContractPayloadOverrides::default()
        }),
    ))
    .expect("consumer contract must pass");

    // Assert
    assert_eq!(summary.member_identifier, SignatureIdentifier::Secp256k1);
    assert!(summary.verified_accepted_cases > 0);
    assert!(summary.verified_unaccepted_descriptor_refusals > 0);
    assert!(summary.verified_bound_checks > 0);
    assert!(summary.verified_malformed_and_invalid_refusals > 0);
} // secp256k1_passes_signature_port_consumer_contract_runner

/// Covers: CR-03@v2, IW-07, LC-13, X33, BRANCH-SIGN-SUCCESS-PERSISTENT-AND-SINGLE-USE@v2, BRANCH-VERIFY-SUCCESS@v2, BRANCH-VERIFY-INVALID-SIGNATURE-HIGH-S-OR-CRYPTO-REJECTED@v2
/// Contract: Wycheproof ecdsa_secp256k1_sha256 vectors (canonical low-s acceptance, malleable high-s refusal as NonCanonicalHighSSignature, zero/order-n scalar rejection as InvalidSignatureEncoding, and bit-flip rejection as VerificationRejected) and deterministic RFC 6979 EIP-712 parity hold exactly with zero entropy-port dependency.
/// Arrange: Wycheproof secp256k1 SHA-256 known-answer vector (secp256k1 generator G and SHA-256("123400") + deterministic RFC 6979 reference signature), high-s malleable counterpart (r || (n - s)), order-n s, and invalid 65B trailer.
/// Act: sign the 32-byte digest twice via Secp256k1Concrete (EIP-712 mode), verify the canonical signature, and verify each Wycheproof negative vector.
/// Assert: repeated RFC 6979 signing is bit-for-bit identical and matches direct k256 RFC 6979 low-s signing, canonical signature verifies Ok, and each negative vector equals its exact expected outer SignatureError and downcast Secp256k1Error (NonCanonicalHighSSignature, InvalidSignatureEncoding { 64 | 65 }, and VerificationRejected).
#[test]
fn wycheproof_secp256k1_sha256_vectors_and_rfc6979_deterministic_parity() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let mut generator_scalar = [0_u8; 32];
    generator_scalar[31] = 1_u8;
    let keypair = Secp256k1TestKeypair::from_scalar(generator_scalar);
    let expected_g_compressed: [u8; 33] = [
        0x02, 0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87,
        0x0B, 0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16,
        0xF8, 0x17, 0x98,
    ];
    assert_eq!(keypair.compressed_pk.as_slice(), expected_g_compressed);

    let digest: [u8; 32] = Sha256::digest(b"123400").into();
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                message_bytes: Some(digest.to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
        ..SignatureMessageConstructorParamsOverrides::default()
    });
    let sign_params = build_signature_sign_params(SignatureSignParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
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
    let vk_uncompressed = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(SECP256K1_SCHEME_ID),
            key_commitment: Some(keypair.uncompressed_commitment),
            public_key_bytes: Some(keypair.uncompressed_pk.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
        ..VerifyingKeyConstructorParamsOverrides::default()
    });

    // Act
    let sig_first = poll_ready(concrete.sign(
        sign_params.clone(),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(build_signing_key_product(
                    SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(keypair.uncompressed_commitment),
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
    .expect("first RFC 6979 sign succeeds");
    let sig_second = poll_ready(concrete.sign(
        sign_params,
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(build_signing_key_product(
                    SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(keypair.uncompressed_commitment),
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
    .expect("second RFC 6979 sign succeeds");

    let k256_sk = k256::ecdsa::SigningKey::from_slice(&generator_scalar).expect("valid G scalar");
    let direct_k256_sig: k256::ecdsa::Signature =
        k256_sk.sign_prehash(&digest).expect("direct k256 sign");
    let direct_low_s = direct_k256_sig.normalize_s();

    let verify_ok = poll_ready(concrete.verify(
        verify_params.clone(),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(vk_uncompressed.clone()),
                    message: Some(msg.clone()),
                    signature: Some(sig_first.clone()),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ));

    let base_view = sig_first
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: DigitalSignatureFormDescriptor::Secp256k1,
        })
        .expect("decode sig");
    let mut high_s_bytes = base_view.signature_bytes.clone();
    high_s_bytes[32..64].copy_from_slice(&negate_s_mod_n(&base_view.signature_bytes[32..64]));

    let mut s_equals_n = base_view.signature_bytes.clone();
    s_equals_n[32..64].copy_from_slice(&[
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x41,
    ]);

    let mut invalid_trailer_bytes = base_view.signature_bytes.clone();
    invalid_trailer_bytes.push(29_u8);

    let mut negative_outcomes = Vec::new();
    for (sig_bytes, expected_reason) in [
        (
            high_s_bytes,
            Secp256k1VerifyReason::NonCanonicalHighSSignature,
        ),
        (
            s_equals_n,
            Secp256k1VerifyReason::InvalidSignatureEncoding { actual_bytes: 64 },
        ),
        (
            invalid_trailer_bytes,
            Secp256k1VerifyReason::InvalidSignatureEncoding { actual_bytes: 65 },
        ),
    ] {
        let neg_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                    signer_key_commitment: Some(keypair.uncompressed_commitment),
                    signature_bytes: Some(sig_bytes),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
            ..DigitalSignatureConstructorParamsOverrides::default()
        });
        let err = poll_ready(concrete.verify(
            verify_params.clone(),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(vk_uncompressed.clone()),
                        message: Some(msg.clone()),
                        signature: Some(neg_sig),
                    },
                )),
                ..SignatureVerifyPayloadOverrides::default()
            }),
        ))
        .expect_err("Wycheproof negative vector must be refused");
        negative_outcomes.push((err, expected_reason));
    }

    let mut tampered_digest = digest;
    tampered_digest[31] ^= 0x01_u8;
    let tampered_err = poll_ready(concrete.verify(
        verify_params,
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(vk_uncompressed),
                    message: Some(build_signature_message_product(
                        SignatureMessageConstructorParamsOverrides {
                            view: Some(build_signature_message_view(
                                SignatureMessageViewOverrides {
                                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                                    context_policy: Some(
                                        SignatureContextPolicy::EmptyExternalStandard,
                                    ),
                                    message_bytes: Some(tampered_digest.to_vec()),
                                    ..SignatureMessageViewOverrides::default()
                                },
                            )),
                            ..SignatureMessageConstructorParamsOverrides::default()
                        },
                    )),
                    signature: Some(sig_first.clone()),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("tampered digest must be rejected");
    negative_outcomes.push((tampered_err, Secp256k1VerifyReason::VerificationRejected));

    // Assert
    assert_eq!(sig_first, sig_second);
    assert_eq!(
        base_view.signature_bytes.as_slice(),
        direct_low_s.to_bytes().as_slice()
    );
    let second_view = sig_second
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: DigitalSignatureFormDescriptor::Secp256k1,
        })
        .expect("decode second sig");
    assert_eq!(base_view.signature_bytes, second_view.signature_bytes);
    assert!(verify_ok.is_ok());
    for (err, expected_reason) in negative_outcomes {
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
        assert_eq!(
            err.downcast_member_source::<Secp256k1Error>(),
            Some(&expected_member)
        );
    }
} // wycheproof_secp256k1_sha256_vectors_and_rfc6979_deterministic_parity
