//! Unit tests for `SignedIntentView::encode_unsigned_frame`, `SignedIntentProduct::try_new`, and `SignedIntentProduct::decode_receipt`.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams, SingleUseWrapperError,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldKind, FieldValue};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
    PrincipalIdFormDescriptor,
};
use crate::key_commitment::{
    KeyCommitmentDomain, KeyCommitmentError, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId,
};

use super::mock_malformed::{
    encode_versioned_domain_corrupted_evm_abi, prepend_version_tag, wrap_malformed_signed_intent,
};
use super::{
    ED25519_SIGNATURE_BYTES, EIP712_HASH_BYTES, EvmSignedIntentViewOverrides, IntentActionKind,
    IntentAndVoucherDomain, IntentAndVoucherEncodingVersion, IntentAndVoucherFormsError,
    IntentNonceConstructorParamsOverrides, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MAX_SECP256K1_SIGNATURE_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES, PqSignedIntentViewOverrides,
    SIGNED_INTENT_DOMAIN_TAG, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    SignedIntentProduct, SignedIntentProductOverrides, SignedIntentReceiptParamsOverrides,
    SignedIntentView, build_evm_signed_intent_view, build_intent_nonce,
    build_pq_signed_intent_view, build_signed_intent_constructor_params,
    build_signed_intent_product, build_signed_intent_product_from_custody,
    build_signed_intent_receipt_params,
};

/// Covers: BS32, LC-13@v2, X33@v2, XA-01@v2, BRANCH-SIGNED-INTENT-UNSIGNED-FRAME-INVALID-VIEW@v2, BRANCH-SIGNED-INTENT-UNSIGNED-FRAME-VALID@v2
/// Contract: SignedIntentView::encode_unsigned_frame rejects malformed unsigned fields and produces a CAIP-2-namespace-bound domain-tagged EvmAbiCodec transcript frame binding unsigned fields while remaining invariant under signer_scheme, signer_key_commitment, and signature_bytes mutations.
/// Arrange: valid EvmEip712 and PqNativeMlDsa87 views (counter 0), signature-mutated twins, nonce-advanced counterfactuals (counter 1), and malformed unsigned views (zero chain_id, zero target_contract, zero expiry, zero EIP-712 domain/struct hashes, zero PQ unsigned digest, empty call_payload).
/// Act: invoke encode_unsigned_frame across valid, signature-mutated, nonce-advanced, and malformed views.
/// Assert: valid views emit exact 512B and 576B frames carrying SIGNED_INTENT_DOMAIN_TAG at offsets 416 and 480 and CAIP-2 namespace wire codes 1_u8 and 2_u8 at offset 95, match their signature-mutated twins, differ from their nonce-advanced counterfactuals and across forms, and every malformed view returns its exact typed error.
#[test]
fn signed_intent_encode_unsigned_frame_validates_unsigned_invariants_and_excludes_signatures() {
    // Arrange
    let valid_evm = SignedIntentView::EvmEip712(build_evm_signed_intent_view(
        EvmSignedIntentViewOverrides::default(),
    ));
    let mutated_sig_evm =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            signer_scheme: Some(SignatureSchemeId::Ed25519),
            signer_key_commitment: Some([0xFE_u8; BYTES64_IDENTIFIER_BYTES]),
            signature_bytes: Some(vec![0xEF_u8; ED25519_SIGNATURE_BYTES]),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let next_nonce_evm =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: None,
                counter: Some(1),
            })),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let valid_pq = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides::default(),
    ));
    let mutated_sig_pq = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            signer_key_commitment: Some([0xCD_u8; BYTES64_IDENTIFIER_BYTES]),
            signature_bytes: Some(vec![0xAB_u8; ML_DSA_87_SIGNATURE_BYTES]),
            ..PqSignedIntentViewOverrides::default()
        },
    ));
    let next_nonce_pq = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: None,
                counter: Some(1),
            })),
            ..PqSignedIntentViewOverrides::default()
        },
    ));
    let zero_chain =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            chain_id: Some(0),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let zero_target =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            target_contract: Some([0_u8; EVM_PRINCIPAL_ID_BYTES]),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let zero_expiry =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            expires_at_unix_seconds: Some(0),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let zero_domain_sep =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            eip712_domain_separator: Some([0_u8; EIP712_HASH_BYTES]),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let zero_struct_hash =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            eip712_struct_hash: Some([0_u8; EIP712_HASH_BYTES]),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let zero_pq_digest = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            unsigned_intent_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..PqSignedIntentViewOverrides::default()
        },
    ));
    let empty_payload =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            call_payload: Some(Vec::new()),
            ..EvmSignedIntentViewOverrides::default()
        }));

    // Act
    let evm_frame = valid_evm
        .encode_unsigned_frame()
        .expect("valid evm unsigned frame");
    let evm_mutated_frame = mutated_sig_evm
        .encode_unsigned_frame()
        .expect("mutated sig evm unsigned frame");
    let next_nonce_evm_frame = next_nonce_evm
        .encode_unsigned_frame()
        .expect("next nonce evm unsigned frame");
    let pq_frame = valid_pq
        .encode_unsigned_frame()
        .expect("valid pq unsigned frame");
    let pq_mutated_frame = mutated_sig_pq
        .encode_unsigned_frame()
        .expect("mutated sig pq unsigned frame");
    let next_nonce_pq_frame = next_nonce_pq
        .encode_unsigned_frame()
        .expect("next nonce pq unsigned frame");

    // Assert
    assert_eq!(evm_frame.len(), 512);
    assert_eq!(pq_frame.len(), 576);
    assert_eq!(evm_frame[95], 1_u8);
    assert_eq!(pq_frame[95], 2_u8);
    assert_eq!(
        &evm_frame[416..416 + SIGNED_INTENT_DOMAIN_TAG.len()],
        SIGNED_INTENT_DOMAIN_TAG
    );
    assert_eq!(
        &pq_frame[480..480 + SIGNED_INTENT_DOMAIN_TAG.len()],
        SIGNED_INTENT_DOMAIN_TAG
    );
    assert_eq!(evm_frame, evm_mutated_frame);
    assert_eq!(pq_frame, pq_mutated_frame);
    assert_ne!(evm_frame, next_nonce_evm_frame);
    assert_ne!(pq_frame, next_nonce_pq_frame);
    assert_ne!(evm_frame, pq_frame);
    assert_eq!(
        zero_chain.encode_unsigned_frame(),
        Err(IntentAndVoucherFormsError::ZeroChainId)
    );
    assert_eq!(
        zero_target.encode_unsigned_frame(),
        Err(IntentAndVoucherFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroPrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            }
        ))
    );
    assert_eq!(
        zero_expiry.encode_unsigned_frame(),
        Err(IntentAndVoucherFormsError::ZeroIntentExpiry)
    );
    assert_eq!(
        zero_domain_sep.encode_unsigned_frame(),
        Err(IntentAndVoucherFormsError::ZeroEip712DomainSeparator)
    );
    assert_eq!(
        zero_struct_hash.encode_unsigned_frame(),
        Err(IntentAndVoucherFormsError::ZeroEip712StructHash)
    );
    assert_eq!(
        zero_pq_digest.encode_unsigned_frame(),
        Err(IntentAndVoucherFormsError::ZeroUnsignedIntentDigest)
    );
    assert_eq!(
        empty_payload.encode_unsigned_frame(),
        Err(
            IntentAndVoucherFormsError::IntentCallPayloadLengthOutOfBounds {
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                actual_bytes: 0,
            }
        )
    );
} // signed_intent_encode_unsigned_frame_validates_unsigned_invariants_and_excludes_signatures

/// Covers: BS32, LC-13@v2, X33@v2, XA-01@v2, BRANCH-SIGNED-INTENT-ENCODE-FORM-MISMATCH, BRANCH-SIGNED-INTENT-ENCODE-UNSIGNED-FIELD-REFUSAL, BRANCH-SIGNED-INTENT-ENCODE-SIGNER-OR-SIGNATURE-REFUSAL
/// Contract: SignedIntentProduct::try_new refuses mismatched descriptor/view pairs, zero or out-of-bounds unsigned fields, non-ML-DSA-87 PQ signers, zero signer_key_commitment, out-of-bounds signature lengths, and all-zero signature bytes.
/// Arrange: mismatched SignedIntentConstructorParams plus targeted invalid unsigned and signer/signature parameter cases.
/// Act: invoke SignedIntentProduct::try_new on each defective parameter set.
/// Assert: each case returns its exact whole IntentAndVoucherFormsError variant.
#[test]
fn signed_intent_try_new_refuses_form_mismatch_unsigned_violations_and_invalid_signers() {
    // Arrange
    let mismatch_params =
        build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                EvmSignedIntentViewOverrides::default(),
            ))),
        });
    let zero_acting_pq =
        build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            view: Some(SignedIntentView::PqNativeMlDsa87(
                build_pq_signed_intent_view(PqSignedIntentViewOverrides {
                    acting_identity: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..PqSignedIntentViewOverrides::default()
                }),
            )),
        });
    let over_max_payload =
        build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                EvmSignedIntentViewOverrides {
                    call_payload: Some(vec![0xAA_u8; MAX_INTENT_CALL_PAYLOAD_BYTES + 1]),
                    ..EvmSignedIntentViewOverrides::default()
                },
            ))),
        });
    let non_mldsa87_pq =
        build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            view: Some(SignedIntentView::PqNativeMlDsa87(
                build_pq_signed_intent_view(PqSignedIntentViewOverrides {
                    signer_scheme: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                    ..PqSignedIntentViewOverrides::default()
                }),
            )),
        });
    let zero_signer_commit =
        build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                EvmSignedIntentViewOverrides {
                    signer_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..EvmSignedIntentViewOverrides::default()
                },
            ))),
        });
    let bad_sig_len =
        build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                EvmSignedIntentViewOverrides {
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    signature_bytes: Some(vec![0x11_u8; MAX_SECP256K1_SIGNATURE_BYTES + 1]),
                    ..EvmSignedIntentViewOverrides::default()
                },
            ))),
        });
    let zero_sig = build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                signer_scheme: Some(SignatureSchemeId::Ed25519),
                signature_bytes: Some(vec![0_u8; ED25519_SIGNATURE_BYTES]),
                ..EvmSignedIntentViewOverrides::default()
            },
        ))),
    });

    // Act
    let r_mismatch = SignedIntentProduct::try_new(mismatch_params);
    let r_acting = SignedIntentProduct::try_new(zero_acting_pq);
    let r_payload = SignedIntentProduct::try_new(over_max_payload);
    let r_pq_scheme = SignedIntentProduct::try_new(non_mldsa87_pq);
    let r_zero_commit = SignedIntentProduct::try_new(zero_signer_commit);
    let r_sig_len = SignedIntentProduct::try_new(bad_sig_len);
    let r_zero_sig = SignedIntentProduct::try_new(zero_sig);

    // Assert
    assert_eq!(
        r_mismatch,
        Err(IntentAndVoucherFormsError::SignedIntentFormMismatch {
            expected_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            actual_form: SignedIntentFormDescriptor::EvmEip712,
        })
    );
    assert_eq!(
        r_acting,
        Err(IntentAndVoucherFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroPrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        ))
    );
    assert_eq!(
        r_payload,
        Err(
            IntentAndVoucherFormsError::IntentCallPayloadLengthOutOfBounds {
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                actual_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES + 1,
            }
        )
    );
    assert_eq!(
        r_pq_scheme,
        Err(IntentAndVoucherFormsError::NonMlDsa87PqIntentSigner {
            actual_scheme: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        })
    );
    assert_eq!(
        r_zero_commit,
        Err(IntentAndVoucherFormsError::ZeroSignerKeyCommitment)
    );
    assert_eq!(
        r_sig_len,
        Err(IntentAndVoucherFormsError::SignatureLengthOutOfBounds {
            scheme_id: SignatureSchemeId::Secp256k1,
            min_bytes: 64,
            max_bytes: MAX_SECP256K1_SIGNATURE_BYTES,
            actual_bytes: MAX_SECP256K1_SIGNATURE_BYTES + 1,
        })
    );
    assert_eq!(
        r_zero_sig,
        Err(IntentAndVoucherFormsError::ZeroSignatureBytes {
            scheme_id: SignatureSchemeId::Ed25519,
        })
    );
} // signed_intent_try_new_refuses_form_mismatch_unsigned_violations_and_invalid_signers

/// Covers: BS32, LC-13@v2, X33@v2, XA-01@v2, BRANCH-SIGNED-INTENT-ENCODE-VALID@v2, BRANCH-SIGNED-INTENT-DECODE-FORM-MISMATCH, BRANCH-SIGNED-INTENT-DECODE-WRAPPER-REFUSAL, BRANCH-SIGNED-INTENT-DECODE-EMPTY-ENCODING, BRANCH-SIGNED-INTENT-DECODE-UNSUPPORTED-VERSION, BRANCH-SIGNED-INTENT-DECODE-CODEC-REFUSAL@v2, BRANCH-SIGNED-INTENT-DECODE-UNKNOWN-WIRE-CODE@v2, BRANCH-SIGNED-INTENT-DECODE-INVARIANT-OR-CANONICAL-REFUSAL@v2, BRANCH-SIGNED-INTENT-DECODE-VALID@v2
/// Contract: SignedIntentProduct::try_new and decode_receipt round-trip valid V1-versioned EvmEip712 and PqNativeMlDsa87 views without consuming self, while decode_receipt refuses form mismatches, SingleUseWrapper descriptor mismatches, empty V1 encodings, unsupported encoding versions, ABI wire corruptions, unknown action/scheme wire codes, and domain-invariant violations without consuming self.
/// Arrange: built and try_new EvmEip712 and PqNativeMlDsa87 products, wrapper-mismatched ClaimVoucher custody, empty 1B V1 product, unsupported 0_u8 and 2_u8 version products, non-canonical trailing-padded Bytes20 static word, unknown action_kind (99_u8), unknown signer_scheme (0_u16), and domain-corrupted non-ML-DSA-87 PQ signer encoding wrapped under valid form descriptors.
/// Act: invoke decode_receipt across valid and corrupted products (including twice on the EvmEip712 product to prove non-consuming borrow semantics).
/// Assert: built and from-custody default EvmEip712 products equal try_new output, EvmEip712 decodes twice and PqNativeMlDsa87 decodes to their exact views, and every corrupted or mismatched receipt returns its exact typed error.
#[test]
fn signed_intent_decode_receipt_round_trips_valid_products_and_refuses_wire_and_domain_corruptions()
{
    // Arrange
    let evm_params =
        build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: None,
        });
    let pq_params =
        build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            view: None,
        });
    let evm_product = SignedIntentProduct::try_new(evm_params.clone()).expect("valid evm product");
    let pq_product = SignedIntentProduct::try_new(pq_params.clone()).expect("valid pq product");

    let wrong_wrapper_custody = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: 8,
        },
        material: SingleUseMaterial::Public(vec![1_u8; 8]),
    })
    .expect("valid ClaimVoucher PublicUnscoped wrapper");
    let wrapper_mismatch_product =
        build_signed_intent_product_from_custody(SignedIntentProductOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            custody: Some(wrong_wrapper_custody),
        });
    let empty_v1_product = wrap_malformed_signed_intent(
        SignedIntentFormDescriptor::EvmEip712,
        vec![IntentAndVoucherEncodingVersion::V1.wire_code()],
    );
    let zero_ver_product = wrap_malformed_signed_intent(
        SignedIntentFormDescriptor::EvmEip712,
        prepend_version_tag(0_u8, &[0xAA_u8; 32]),
    );
    let unsupported_v2_product = wrap_malformed_signed_intent(
        SignedIntentFormDescriptor::EvmEip712,
        prepend_version_tag(2_u8, &[0xAA_u8; 32]),
    );

    let mut dirty_abi_bytes = evm_product
        .expose_for_custody()
        .expect("custody bytes")
        .to_vec();
    dirty_abi_bytes[64] = 0x01;
    let dirty_abi_product =
        wrap_malformed_signed_intent(SignedIntentFormDescriptor::EvmEip712, dirty_abi_bytes);

    let evm_schema = SignedIntentFormDescriptor::EvmEip712
        .schema()
        .expect("evm schema");
    let pq_schema = SignedIntentFormDescriptor::PqNativeMlDsa87
        .schema()
        .expect("pq schema");

    let unknown_action_product = wrap_malformed_signed_intent(
        SignedIntentFormDescriptor::EvmEip712,
        encode_versioned_domain_corrupted_evm_abi(
            &evm_schema,
            vec![
                FieldValue::Uint64(8_453),
                FieldValue::Bytes20([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
                FieldValue::Bytes20([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
                FieldValue::Uint8(99),
                FieldValue::Uint64(0),
                FieldValue::Uint64(1_900_000_600),
                FieldValue::Bytes32([0x33_u8; EIP712_HASH_BYTES]),
                FieldValue::Bytes32([0x44_u8; EIP712_HASH_BYTES]),
                FieldValue::Bytes(vec![0xAA]),
                FieldValue::Uint16(SignatureSchemeId::Ed25519.wire_code()),
                FieldValue::Bytes64([0x55_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0x66_u8; ED25519_SIGNATURE_BYTES]),
            ],
        ),
    );
    let unknown_scheme_product = wrap_malformed_signed_intent(
        SignedIntentFormDescriptor::EvmEip712,
        encode_versioned_domain_corrupted_evm_abi(
            &evm_schema,
            vec![
                FieldValue::Uint64(8_453),
                FieldValue::Bytes20([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
                FieldValue::Bytes20([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
                FieldValue::Uint8(IntentActionKind::Lock.wire_code()),
                FieldValue::Uint64(0),
                FieldValue::Uint64(1_900_000_600),
                FieldValue::Bytes32([0x33_u8; EIP712_HASH_BYTES]),
                FieldValue::Bytes32([0x44_u8; EIP712_HASH_BYTES]),
                FieldValue::Bytes(vec![0xAA]),
                FieldValue::Uint16(0),
                FieldValue::Bytes64([0x55_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0x66_u8; ED25519_SIGNATURE_BYTES]),
            ],
        ),
    );
    let non_mldsa87_pq_wire = wrap_malformed_signed_intent(
        SignedIntentFormDescriptor::PqNativeMlDsa87,
        encode_versioned_domain_corrupted_evm_abi(
            &pq_schema,
            vec![
                FieldValue::Uint64(8_453),
                FieldValue::Bytes64([0x12_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes64([0x23_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint8(IntentActionKind::RotatePqKeyCommitment.wire_code()),
                FieldValue::Uint64(1),
                FieldValue::Uint64(1_900_000_600),
                FieldValue::Bytes64([0x34_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0xAA]),
                FieldValue::Uint16(SignatureSchemeId::Secp256k1.wire_code()),
                FieldValue::Bytes64([0x45_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0x56_u8; ML_DSA_87_SIGNATURE_BYTES]),
            ],
        ),
    );
    let also_built = build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let default_from_custody =
        build_signed_intent_product_from_custody(SignedIntentProductOverrides::default());

    // Act
    let mismatch_err = evm_product.decode_receipt(build_signed_intent_receipt_params(
        SignedIntentReceiptParamsOverrides {
            accepted_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        },
    ));
    let wrapper_err = wrapper_mismatch_product.decode_receipt(build_signed_intent_receipt_params(
        SignedIntentReceiptParamsOverrides::default(),
    ));
    let empty_err = empty_v1_product.decode_receipt(build_signed_intent_receipt_params(
        SignedIntentReceiptParamsOverrides::default(),
    ));
    let zero_ver_err = zero_ver_product.decode_receipt(build_signed_intent_receipt_params(
        SignedIntentReceiptParamsOverrides::default(),
    ));
    let unsupported_v2_err = unsupported_v2_product.decode_receipt(
        build_signed_intent_receipt_params(SignedIntentReceiptParamsOverrides::default()),
    );
    let evm_decoded_first = evm_product
        .decode_receipt(build_signed_intent_receipt_params(
            SignedIntentReceiptParamsOverrides {
                accepted_form: Some(SignedIntentFormDescriptor::EvmEip712),
            },
        ))
        .expect("first borrow decode");
    let evm_decoded_second = evm_product
        .decode_receipt(build_signed_intent_receipt_params(
            SignedIntentReceiptParamsOverrides {
                accepted_form: Some(SignedIntentFormDescriptor::EvmEip712),
            },
        ))
        .expect("second borrow decode");
    let pq_decoded = pq_product
        .decode_receipt(build_signed_intent_receipt_params(
            SignedIntentReceiptParamsOverrides {
                accepted_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            },
        ))
        .expect("pq borrow decode");
    let codec_err = dirty_abi_product.decode_receipt(build_signed_intent_receipt_params(
        SignedIntentReceiptParamsOverrides::default(),
    ));
    let action_err = unknown_action_product.decode_receipt(build_signed_intent_receipt_params(
        SignedIntentReceiptParamsOverrides::default(),
    ));
    let scheme_err = unknown_scheme_product.decode_receipt(build_signed_intent_receipt_params(
        SignedIntentReceiptParamsOverrides::default(),
    ));
    let pq_signer_err = non_mldsa87_pq_wire.decode_receipt(build_signed_intent_receipt_params(
        SignedIntentReceiptParamsOverrides {
            accepted_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        },
    ));

    // Assert
    assert_eq!(also_built, evm_product);
    assert_eq!(default_from_custody, evm_product);
    assert_eq!(evm_decoded_first, evm_params.view);
    assert_eq!(evm_decoded_second, evm_params.view);
    assert_eq!(pq_decoded, pq_params.view);
    assert_eq!(
        mismatch_err,
        Err(IntentAndVoucherFormsError::SignedIntentFormMismatch {
            expected_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            actual_form: SignedIntentFormDescriptor::EvmEip712,
        })
    );
    assert_eq!(
        wrapper_err,
        Err(IntentAndVoucherFormsError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 8,
                },
                actual_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                    declared_byte_length: 8,
                },
            }
        ))
    );
    assert_eq!(
        empty_err,
        Err(IntentAndVoucherFormsError::EmptyProductEncoding)
    );
    assert_eq!(
        zero_ver_err,
        Err(IntentAndVoucherFormsError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        unsupported_v2_err,
        Err(IntentAndVoucherFormsError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        codec_err,
        Err(IntentAndVoucherFormsError::CanonicalCodec(
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes20,
            }
        ))
    );
    assert_eq!(
        action_err,
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::IntentAction,
            wire_code: 99,
        })
    );
    assert_eq!(
        scheme_err,
        Err(IntentAndVoucherFormsError::KeyCommitment(
            KeyCommitmentError::UnknownU16WireCode {
                domain: KeyCommitmentDomain::SignatureScheme,
                wire_code: 0,
            }
        ))
    );
    assert_eq!(
        pq_signer_err,
        Err(IntentAndVoucherFormsError::NonMlDsa87PqIntentSigner {
            actual_scheme: SignatureSchemeId::Secp256k1,
        })
    );
} // signed_intent_decode_receipt_round_trips_valid_products_and_refuses_wire_and_domain_corruptions
