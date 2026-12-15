//! Unit tests for `ClaimVoucherView::encode_unsigned_voucher_preimage`, `ClaimVoucherProduct::try_new`, and `ClaimVoucherProduct::decode_receipt`.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams, SingleUseWrapperError,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
    PrincipalIdFormDescriptor,
};
use crate::key_commitment::{
    KeyCommitmentDomain, KeyCommitmentError, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};

use super::mock_malformed::{
    encode_versioned_domain_corrupted_evm_abi, prepend_v1_tag, prepend_version_tag,
    wrap_malformed_claim_voucher,
};
use super::{
    BaseDualSignedClaimVoucherViewOverrides, CLAIM_VOUCHER_SCHEMA_TAG, ClaimProofClassIdentifier,
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
    ClaimVoucherProductOverrides, ClaimVoucherReceiptParamsOverrides, ClaimVoucherView,
    ED25519_SIGNATURE_BYTES, IntentAndVoucherDomain, IntentAndVoucherEncodingVersion,
    IntentAndVoucherFormsError, PqClaimVoucherViewOverrides,
    VoucherNonceConstructorParamsOverrides, build_base_dual_signed_claim_voucher_view,
    build_claim_voucher_constructor_params, build_claim_voucher_product,
    build_claim_voucher_product_from_custody, build_claim_voucher_receipt_params,
    build_pq_claim_voucher_view, build_voucher_nonce,
};

/// Covers: PC-03@v2, X33@v2, XA-01@v2, BRANCH-CLAIM-VOUCHER-UNSIGNED-PREIMAGE-INVALID-VIEW, BRANCH-CLAIM-VOUCHER-UNSIGNED-PREIMAGE-VALID
/// Contract: ClaimVoucherView::encode_unsigned_voucher_preimage rejects malformed CT-CLAIM-VOUCHER-V1 unsigned fields and produces a schema-tagged EvmAbiCodec preimage binding unsigned fields while remaining invariant under trailing PQ and classical signature/verifier mutations.
/// Arrange: valid BaseDualSigned and PqPureMlDsa87 views (nonce 1), attestation-mutated twins, nonce-advanced counterfactuals (nonce 2), and malformed unsigned views (claimant == registry, Blake3Bao1k root, expires_at <= issued_at).
/// Act: invoke encode_unsigned_voucher_preimage on valid, signature-mutated, nonce-advanced, and malformed views.
/// Assert: valid views emit exact 608B and 672B preimages carrying CLAIM_VOUCHER_SCHEMA_TAG at offsets 576 and 640, match their signature-mutated twins, differ from their nonce-advanced counterfactuals and across forms, and malformed views return exact typed errors.
#[test]
fn claim_voucher_encode_unsigned_preimage_validates_fields_and_excludes_attestor_signatures() {
    // Arrange
    let valid_dual = ClaimVoucherView::BaseDualSigned(build_base_dual_signed_claim_voucher_view(
        BaseDualSignedClaimVoucherViewOverrides::default(),
    ));
    let mutated_dual = ClaimVoucherView::BaseDualSigned(build_base_dual_signed_claim_voucher_view(
        BaseDualSignedClaimVoucherViewOverrides {
            pq_verifier_key_commitment: Some([0xAA_u8; BYTES64_IDENTIFIER_BYTES]),
            mldsa87_signature: Some(vec![0xBB_u8; ML_DSA_87_SIGNATURE_BYTES]),
            classical_verifier_key_id: Some([0xCC_u8; BYTES64_IDENTIFIER_BYTES]),
            classical_verifier_scheme: Some(SignatureSchemeId::Secp256k1),
            classical_verifier_key_commitment: Some([0xDD_u8; BYTES64_IDENTIFIER_BYTES]),
            classical_signature: Some(vec![0xEE_u8; 65]),
            ..BaseDualSignedClaimVoucherViewOverrides::default()
        },
    ));
    let next_nonce_dual = ClaimVoucherView::BaseDualSigned(
        build_base_dual_signed_claim_voucher_view(BaseDualSignedClaimVoucherViewOverrides {
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: None,
                    nonce: Some(2),
                },
            )),
            ..BaseDualSignedClaimVoucherViewOverrides::default()
        }),
    );
    let valid_pq = ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(
        PqClaimVoucherViewOverrides::default(),
    ));
    let mutated_pq =
        ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
            pq_verifier_key_commitment: Some([0x19_u8; BYTES64_IDENTIFIER_BYTES]),
            mldsa87_signature: Some(vec![0x29_u8; ML_DSA_87_SIGNATURE_BYTES]),
            ..PqClaimVoucherViewOverrides::default()
        }));
    let next_nonce_pq =
        ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: None,
                    nonce: Some(2),
                },
            )),
            ..PqClaimVoucherViewOverrides::default()
        }));
    let same_claimant_registry = ClaimVoucherView::BaseDualSigned(
        build_base_dual_signed_claim_voucher_view(BaseDualSignedClaimVoucherViewOverrides {
            registry_contract: Some([0x71_u8; EVM_PRINCIPAL_ID_BYTES]),
            claimant_identity: Some([0x71_u8; EVM_PRINCIPAL_ID_BYTES]),
            ..BaseDualSignedClaimVoucherViewOverrides::default()
        }),
    );
    let bao_root_view =
        ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
            claim_set_root: Some(build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                bytes: None,
            })),
            ..PqClaimVoucherViewOverrides::default()
        }));
    let inverted_window =
        ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
            issued_at_unix_seconds: Some(500),
            expires_at_unix_seconds: Some(500),
            ..PqClaimVoucherViewOverrides::default()
        }));

    // Act
    let dual_preimage = valid_dual
        .encode_unsigned_voucher_preimage()
        .expect("valid dual preimage");
    let dual_mutated_preimage = mutated_dual
        .encode_unsigned_voucher_preimage()
        .expect("mutated dual preimage");
    let next_nonce_dual_preimage = next_nonce_dual
        .encode_unsigned_voucher_preimage()
        .expect("next nonce dual preimage");
    let pq_preimage = valid_pq
        .encode_unsigned_voucher_preimage()
        .expect("valid pq preimage");
    let pq_mutated_preimage = mutated_pq
        .encode_unsigned_voucher_preimage()
        .expect("mutated pq preimage");
    let next_nonce_pq_preimage = next_nonce_pq
        .encode_unsigned_voucher_preimage()
        .expect("next nonce pq preimage");

    // Assert
    assert_eq!(dual_preimage.len(), 608);
    assert_eq!(pq_preimage.len(), 672);
    assert_eq!(
        &dual_preimage[576..576 + CLAIM_VOUCHER_SCHEMA_TAG.len()],
        CLAIM_VOUCHER_SCHEMA_TAG
    );
    assert_eq!(
        &pq_preimage[640..640 + CLAIM_VOUCHER_SCHEMA_TAG.len()],
        CLAIM_VOUCHER_SCHEMA_TAG
    );
    assert_eq!(dual_preimage, dual_mutated_preimage);
    assert_eq!(pq_preimage, pq_mutated_preimage);
    assert_ne!(dual_preimage, next_nonce_dual_preimage);
    assert_ne!(pq_preimage, next_nonce_pq_preimage);
    assert_ne!(dual_preimage, pq_preimage);
    assert_eq!(
        same_claimant_registry.encode_unsigned_voucher_preimage(),
        Err(IntentAndVoucherFormsError::ClaimantMatchesRegistryContract)
    );
    assert_eq!(
        bao_root_view.encode_unsigned_voucher_preimage(),
        Err(IntentAndVoucherFormsError::NonCtMerkle512ClaimSetRoot {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        inverted_window.encode_unsigned_voucher_preimage(),
        Err(IntentAndVoucherFormsError::InvalidVoucherValidityWindow {
            issued_at_unix_seconds: 500,
            expires_at_unix_seconds: 500,
        })
    );
} // claim_voucher_encode_unsigned_preimage_validates_fields_and_excludes_attestor_signatures

/// Covers: PC-03@v2, X33@v2, XA-01@v2, BRANCH-CLAIM-VOUCHER-ENCODE-FORM-MISMATCH, BRANCH-CLAIM-VOUCHER-ENCODE-UNSIGNED-FIELD-REFUSAL, BRANCH-CLAIM-VOUCHER-ENCODE-PQ-ATTESTOR-REFUSAL, BRANCH-CLAIM-VOUCHER-ENCODE-CLASSICAL-DUAL-REFUSAL
/// Contract: ClaimVoucherProduct::try_new refuses mismatched descriptor/view pairs, invalid CT-CLAIM-VOUCHER-V1 unsigned payload bindings, invalid ML-DSA-87 primary attestor fields, and invalid or duplicate classical dual-signature fields on BaseDualSigned.
/// Arrange: mismatched ClaimVoucherConstructorParams plus targeted unsigned, PQ attestor, and classical dual-signature refusal cases.
/// Act: invoke ClaimVoucherProduct::try_new on each defective parameter set.
/// Assert: each case returns its exact whole IntentAndVoucherFormsError variant.
#[test]
fn claim_voucher_try_new_refuses_form_mismatch_unsigned_pq_attestor_and_classical_dual_violations()
{
    // Arrange
    let mismatch = build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: Some(ClaimVoucherView::BaseDualSigned(
            build_base_dual_signed_claim_voucher_view(
                BaseDualSignedClaimVoucherViewOverrides::default(),
            ),
        )),
    });
    let zero_registry =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            view: Some(ClaimVoucherView::BaseDualSigned(
                build_base_dual_signed_claim_voucher_view(
                    BaseDualSignedClaimVoucherViewOverrides {
                        registry_contract: Some([0_u8; EVM_PRINCIPAL_ID_BYTES]),
                        ..BaseDualSignedClaimVoucherViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_verifier_id =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            view: Some(ClaimVoucherView::PqPureMlDsa87(
                build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
                    verifier_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..PqClaimVoucherViewOverrides::default()
                }),
            )),
        });
    let zero_claimant_pq =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            view: Some(ClaimVoucherView::PqPureMlDsa87(
                build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
                    claimant_pq_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..PqClaimVoucherViewOverrides::default()
                }),
            )),
        });
    let non_mldsa87_attestor =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            view: Some(ClaimVoucherView::PqPureMlDsa87(
                build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
                    pq_verifier_scheme: Some(SignatureSchemeId::MlDsa65),
                    ..PqClaimVoucherViewOverrides::default()
                }),
            )),
        });
    let zero_pq_sig =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            view: Some(ClaimVoucherView::PqPureMlDsa87(
                build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
                    mldsa87_signature: Some(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
                    ..PqClaimVoucherViewOverrides::default()
                }),
            )),
        });
    let zero_classical_id =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            view: Some(ClaimVoucherView::BaseDualSigned(
                build_base_dual_signed_claim_voucher_view(
                    BaseDualSignedClaimVoucherViewOverrides {
                        classical_verifier_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                        ..BaseDualSignedClaimVoucherViewOverrides::default()
                    },
                ),
            )),
        });
    let pq_in_classical_slot =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            view: Some(ClaimVoucherView::BaseDualSigned(
                build_base_dual_signed_claim_voucher_view(
                    BaseDualSignedClaimVoucherViewOverrides {
                        classical_verifier_scheme: Some(SignatureSchemeId::MlDsa87),
                        ..BaseDualSignedClaimVoucherViewOverrides::default()
                    },
                ),
            )),
        });
    let dup_dual_commit =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            view: Some(ClaimVoucherView::BaseDualSigned(
                build_base_dual_signed_claim_voucher_view(
                    BaseDualSignedClaimVoucherViewOverrides {
                        pq_verifier_key_commitment: Some([0x76_u8; BYTES64_IDENTIFIER_BYTES]),
                        classical_verifier_key_commitment: Some(
                            [0x76_u8; BYTES64_IDENTIFIER_BYTES],
                        ),
                        ..BaseDualSignedClaimVoucherViewOverrides::default()
                    },
                ),
            )),
        });

    // Act
    let r_mismatch = ClaimVoucherProduct::try_new(mismatch);
    let r_zero_reg = ClaimVoucherProduct::try_new(zero_registry);
    let r_zero_vid = ClaimVoucherProduct::try_new(zero_verifier_id);
    let r_zero_cpq = ClaimVoucherProduct::try_new(zero_claimant_pq);
    let r_bad_pq = ClaimVoucherProduct::try_new(non_mldsa87_attestor);
    let r_zero_pq_sig = ClaimVoucherProduct::try_new(zero_pq_sig);
    let r_zero_cid = ClaimVoucherProduct::try_new(zero_classical_id);
    let r_pq_in_classical = ClaimVoucherProduct::try_new(pq_in_classical_slot);
    let r_dup = ClaimVoucherProduct::try_new(dup_dual_commit);

    // Assert
    assert_eq!(
        r_mismatch,
        Err(IntentAndVoucherFormsError::ClaimVoucherFormMismatch {
            expected_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            actual_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        })
    );
    assert_eq!(
        r_zero_reg,
        Err(IntentAndVoucherFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroPrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            }
        ))
    );
    assert_eq!(
        r_zero_vid,
        Err(IntentAndVoucherFormsError::ZeroVerifierKeyId)
    );
    assert_eq!(
        r_zero_cpq,
        Err(IntentAndVoucherFormsError::KeyCommitment(
            KeyCommitmentError::ZeroPqKeyCommitment
        ))
    );
    assert_eq!(
        r_bad_pq,
        Err(IntentAndVoucherFormsError::NonMlDsa87VoucherAttestor {
            actual_scheme: SignatureSchemeId::MlDsa65,
        })
    );
    assert_eq!(
        r_zero_pq_sig,
        Err(IntentAndVoucherFormsError::ZeroSignatureBytes {
            scheme_id: SignatureSchemeId::MlDsa87,
        })
    );
    assert_eq!(
        r_zero_cid,
        Err(IntentAndVoucherFormsError::ZeroClassicalVerifierKeyId)
    );
    assert_eq!(
        r_pq_in_classical,
        Err(IntentAndVoucherFormsError::NonClassicalDualVoucherScheme {
            actual_scheme: SignatureSchemeId::MlDsa87,
        })
    );
    assert_eq!(
        r_dup,
        Err(IntentAndVoucherFormsError::DuplicateDualVoucherKeyCommitment)
    );
} // claim_voucher_try_new_refuses_form_mismatch_unsigned_pq_attestor_and_classical_dual_violations

/// Covers: PC-03@v2, X33@v2, XA-01@v2, BRANCH-CLAIM-VOUCHER-ENCODE-VALID@v2, BRANCH-CLAIM-VOUCHER-DECODE-FORM-MISMATCH, BRANCH-CLAIM-VOUCHER-DECODE-WRAPPER-REFUSAL, BRANCH-CLAIM-VOUCHER-DECODE-EMPTY-ENCODING, BRANCH-CLAIM-VOUCHER-DECODE-UNSUPPORTED-VERSION, BRANCH-CLAIM-VOUCHER-DECODE-CODEC-REFUSAL@v2, BRANCH-CLAIM-VOUCHER-DECODE-UNKNOWN-WIRE-CODE@v2, BRANCH-CLAIM-VOUCHER-DECODE-INVARIANT-OR-CANONICAL-REFUSAL@v2, BRANCH-CLAIM-VOUCHER-DECODE-VALID@v2
/// Contract: ClaimVoucherProduct::try_new and decode_receipt round-trip valid V1-versioned BaseDualSigned and PqPureMlDsa87 views without consuming self, while decode_receipt refuses form mismatches, SingleUseWrapper descriptor mismatches, empty V1 encodings, unsupported encoding versions, ABI wire truncations, unknown proof-class/scheme wire codes, and domain-invariant violations.
/// Arrange: built and try_new BaseDualSigned and PqPureMlDsa87 products, wrapper-mismatched SignedIntent custody, empty 1B V1 product, unsupported 9_u8 version product, V1-prefixed truncated 16-byte wire product, unknown proof_class (99_u8), unknown classical_verifier_scheme (99_u16), and all-zero claim_set_root wire product.
/// Act: invoke decode_receipt across valid and corrupted products (including twice on the BaseDualSigned product to prove non-consuming borrow semantics).
/// Assert: built and from-custody default BaseDualSigned products equal try_new output, BaseDualSigned decodes twice and PqPureMlDsa87 decodes to their exact views, and every corrupted or mismatched receipt returns its exact typed error.
#[test]
fn claim_voucher_decode_receipt_round_trips_valid_products_and_refuses_wire_and_domain_corruptions()
{
    // Arrange
    let dual_params =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            view: None,
        });
    let pq_params =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            view: None,
        });
    let dual_product = ClaimVoucherProduct::try_new(dual_params.clone()).expect("valid dual");
    let pq_product = ClaimVoucherProduct::try_new(pq_params.clone()).expect("valid pq");

    let wrong_wrapper_custody = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 8,
        },
        material: SingleUseMaterial::Public(vec![1_u8; 8]),
    })
    .expect("valid SignedIntent PublicUnscoped wrapper");
    let wrapper_mismatch_product =
        build_claim_voucher_product_from_custody(ClaimVoucherProductOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            custody: Some(wrong_wrapper_custody),
        });
    let empty_v1_product = wrap_malformed_claim_voucher(
        ClaimVoucherFormDescriptor::BaseDualSigned,
        vec![IntentAndVoucherEncodingVersion::V1.wire_code()],
    );
    let unsupported_ver_product = wrap_malformed_claim_voucher(
        ClaimVoucherFormDescriptor::BaseDualSigned,
        prepend_version_tag(9_u8, &[0xBB_u8; 32]),
    );
    let truncated_product = wrap_malformed_claim_voucher(
        ClaimVoucherFormDescriptor::BaseDualSigned,
        prepend_v1_tag(vec![0xAA_u8; 16]),
    );
    let dual_schema = ClaimVoucherFormDescriptor::BaseDualSigned
        .schema()
        .expect("dual schema");
    let pq_schema = ClaimVoucherFormDescriptor::PqPureMlDsa87
        .schema()
        .expect("pq schema");

    let unknown_proof_class = wrap_malformed_claim_voucher(
        ClaimVoucherFormDescriptor::PqPureMlDsa87,
        encode_versioned_domain_corrupted_evm_abi(
            &pq_schema,
            vec![
                FieldValue::Uint64(8_453),
                FieldValue::Bytes64([0x81_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint64(1),
                FieldValue::Bytes64([0x82_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes64([0x83_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes64([0x84_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes64([0x85_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint8(99),
                FieldValue::Bytes64([0x5A_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint64(1_900_000_000),
                FieldValue::Uint64(1_900_000_600),
                FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                FieldValue::Bytes64([0x86_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0x87_u8; ML_DSA_87_SIGNATURE_BYTES]),
            ],
        ),
    );
    let unknown_classical_scheme = wrap_malformed_claim_voucher(
        ClaimVoucherFormDescriptor::BaseDualSigned,
        encode_versioned_domain_corrupted_evm_abi(
            &dual_schema,
            vec![
                FieldValue::Uint64(8_453),
                FieldValue::Bytes20([0x71_u8; EVM_PRINCIPAL_ID_BYTES]),
                FieldValue::Uint64(1),
                FieldValue::Bytes64([0x72_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes20([0x73_u8; EVM_PRINCIPAL_ID_BYTES]),
                FieldValue::Bytes64([0x74_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes64([0x75_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint8(ClaimProofClassIdentifier::Provenance.wire_code()),
                FieldValue::Bytes64([0x5A_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint64(1_900_000_000),
                FieldValue::Uint64(1_900_000_600),
                FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                FieldValue::Bytes64([0x76_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES]),
                FieldValue::Bytes64([0x78_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint16(99),
                FieldValue::Bytes64([0x79_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0x7A_u8; ED25519_SIGNATURE_BYTES]),
            ],
        ),
    );
    let zero_root_wire = wrap_malformed_claim_voucher(
        ClaimVoucherFormDescriptor::PqPureMlDsa87,
        encode_versioned_domain_corrupted_evm_abi(
            &pq_schema,
            vec![
                FieldValue::Uint64(8_453),
                FieldValue::Bytes64([0x81_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint64(1),
                FieldValue::Bytes64([0x82_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes64([0x83_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes64([0x84_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes64([0x85_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint8(ClaimProofClassIdentifier::Provenance.wire_code()),
                FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Uint64(1_900_000_000),
                FieldValue::Uint64(1_900_000_600),
                FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                FieldValue::Bytes64([0x86_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0x87_u8; ML_DSA_87_SIGNATURE_BYTES]),
            ],
        ),
    );
    let built_dual = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default());
    let default_from_custody =
        build_claim_voucher_product_from_custody(ClaimVoucherProductOverrides::default());

    // Act
    let mismatch_err = dual_product.decode_receipt(build_claim_voucher_receipt_params(
        ClaimVoucherReceiptParamsOverrides {
            accepted_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        },
    ));
    let wrapper_err = wrapper_mismatch_product.decode_receipt(build_claim_voucher_receipt_params(
        ClaimVoucherReceiptParamsOverrides::default(),
    ));
    let empty_err = empty_v1_product.decode_receipt(build_claim_voucher_receipt_params(
        ClaimVoucherReceiptParamsOverrides::default(),
    ));
    let ver_err = unsupported_ver_product.decode_receipt(build_claim_voucher_receipt_params(
        ClaimVoucherReceiptParamsOverrides::default(),
    ));
    let dual_decoded_first = dual_product
        .decode_receipt(build_claim_voucher_receipt_params(
            ClaimVoucherReceiptParamsOverrides::default(),
        ))
        .expect("first dual decode");
    let dual_decoded_second = dual_product
        .decode_receipt(build_claim_voucher_receipt_params(
            ClaimVoucherReceiptParamsOverrides::default(),
        ))
        .expect("second dual decode");
    let pq_decoded = pq_product
        .decode_receipt(build_claim_voucher_receipt_params(
            ClaimVoucherReceiptParamsOverrides {
                accepted_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            },
        ))
        .expect("pq voucher decode");
    let trunc_err = truncated_product.decode_receipt(build_claim_voucher_receipt_params(
        ClaimVoucherReceiptParamsOverrides::default(),
    ));
    let proof_err = unknown_proof_class.decode_receipt(build_claim_voucher_receipt_params(
        ClaimVoucherReceiptParamsOverrides {
            accepted_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        },
    ));
    let scheme_err = unknown_classical_scheme.decode_receipt(build_claim_voucher_receipt_params(
        ClaimVoucherReceiptParamsOverrides::default(),
    ));
    let root_err = zero_root_wire.decode_receipt(build_claim_voucher_receipt_params(
        ClaimVoucherReceiptParamsOverrides {
            accepted_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        },
    ));

    // Assert
    assert_eq!(built_dual, dual_product);
    assert_eq!(default_from_custody, dual_product);
    assert_eq!(dual_decoded_first, dual_params.view);
    assert_eq!(dual_decoded_second, dual_params.view);
    assert_eq!(pq_decoded, pq_params.view);
    assert_eq!(
        mismatch_err,
        Err(IntentAndVoucherFormsError::ClaimVoucherFormMismatch {
            expected_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            actual_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        })
    );
    assert_eq!(
        wrapper_err,
        Err(IntentAndVoucherFormsError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                    declared_byte_length: 8,
                },
                actual_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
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
        ver_err,
        Err(IntentAndVoucherFormsError::UnsupportedEncodingVersion { wire_code: 9 })
    );
    assert_eq!(
        trunc_err,
        Err(IntentAndVoucherFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 16,
            }
        ))
    );
    assert_eq!(
        proof_err,
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::ClaimProofClass,
            wire_code: 99,
        })
    );
    assert_eq!(
        scheme_err,
        Err(IntentAndVoucherFormsError::KeyCommitment(
            KeyCommitmentError::UnknownU16WireCode {
                domain: KeyCommitmentDomain::SignatureScheme,
                wire_code: 99,
            }
        ))
    );
    assert_eq!(
        root_err,
        Err(IntentAndVoucherFormsError::MerkleCommitment(
            MerkleCommitmentError::AllZeroMerkleRoot {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            }
        ))
    );
} // claim_voucher_decode_receipt_round_trips_valid_products_and_refuses_wire_and_domain_corruptions
