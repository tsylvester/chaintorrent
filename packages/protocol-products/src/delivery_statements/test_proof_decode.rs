//! Unit tests for [`DeliveryProofProduct::decode_receipt`] across standalone form, empty/version, wire, header, purpose, and domain-invariant refusals and relational `(statement, proof)` checks.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{CredentialForm, IdentityScope};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES};

use super::mock_malformed::{
    decode_raw_v1_evm_fields, encode_raw_v1_evm_fields, prepend_wire_version,
};
use super::{
    AlternativeDConjunctiveMintStatementViewOverrides, BLS12_381_SCALAR_MODULUS_BE,
    ChainedSchnorrMintStatementViewOverrides, DeliveryProofConstructorParamsOverrides,
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryProofReceiptParamsOverrides,
    DeliveryPurpose, DeliveryStatementCommonContextOverrides,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementVersion, DeliveryStatementView,
    DeliveryStatementsDomain, DeliveryStatementsEncodingVersion, DeliveryStatementsError,
    RelatedDeliveryStatementProofPairOverrides, VerifierForm,
    build_alternative_d_conjunctive_mint_statement_view, build_chained_schnorr_mint_statement_view,
    build_delivery_proof_product, build_delivery_proof_receipt_params,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_related_delivery_statement_proof_pair,
};

/// Covers: CD-01@v2, CD-02@v2, CR-09@v2, S32@v2, XA-01@v2, BRANCH-PROOF-DECODE-FORM-MISMATCH@v2, BRANCH-PROOF-DECODE-EMPTY-ENCODING, BRANCH-PROOF-DECODE-UNSUPPORTED-VERSION, BRANCH-PROOF-DECODE-CODEC-REFUSAL@v2, BRANCH-PROOF-DECODE-HEADER-OR-PURPOSE-REFUSAL@v2, BRANCH-PROOF-DECODE-DOMAIN-INVARIANT-REFUSAL@v2, BRANCH-PROOF-DECODE-STATEMENT-RELATION-REFUSAL@v2, BRANCH-PROOF-DECODE-VALID@v2
/// Contract: DeliveryProofProduct::decode_receipt refuses mismatched accepted_form, empty 0-byte encodings, unsupported leading version bytes, empty/truncated V1-prefixed EvmAbiCodec wire slices, unknown or mismatched proof header wire codes, disallowed purposes, violated Schnorr/G2/LNP22 domain invariants, and mismatched (including Cat5 vs Cat3) or malformed expected_statement companions, while decoding valid standalone and relational pairs cleanly.
/// Arrange: valid AlternativeDConjunctiveRegimeBMint related (statement, proof) pair, empty 0-byte, version-0, version-2, 1-byte [1], and 13-byte [1, 0..12] truncated proof wrappers, V1-prefixed mutated proof wrappers (unknown version, mismatched version, mismatched verifier, conjunctive Grant, Resale on Mint, zero T3 digest, unreduced BLS12-381 scalar, duplicate LNP22 round digest), and five relational refusal companions (wrong statement form, cross-category Cat5 statement against Cat3 proof, malformed empty statement, Replacement statement against Mint proof, and different shared_t3_context_digest statement).
/// Act: invoke decode_receipt across all standalone refusal wrappers, all five relational refusal companions, and the valid related pair.
/// Assert: every standalone and relational refusal returns its exact whole DeliveryStatementsError variant, malformed empty statement propagates EmptyProductEncoding intact, and the valid related pair decodes cleanly.
#[test]
fn proof_decode_receipt_enforces_empty_version_wire_header_domain_and_statement_relation_conformance()
 {
    // Arrange
    let stmt_form = DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint;
    let proof_form = DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint;
    let proof_schema = proof_form.schema().expect("alt-d mint proof schema");
    let valid_pair =
        build_related_delivery_statement_proof_pair(RelatedDeliveryStatementProofPairOverrides {
            statement: Some(build_delivery_statement_product(
                DeliveryStatementConstructorParamsOverrides {
                    form_descriptor: Some(stmt_form),
                    view: None,
                },
            )),
            proof: None,
        });
    let base_fields = decode_raw_v1_evm_fields(&proof_schema, &valid_pair.proof.encoding);
    let valid_abi = &valid_pair.proof.encoding[ENCODING_VERSION_TAG_BYTES..];

    let empty_proof = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: Vec::new(),
    };
    let ver_zero_proof = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: prepend_wire_version(0_u8, valid_abi),
    };
    let ver_two_proof = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: prepend_wire_version(2_u8, valid_abi),
    };
    let v1_only_proof = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: vec![DeliveryStatementsEncodingVersion::V1.wire_code()],
    };
    let short_proof = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: prepend_wire_version(
            DeliveryStatementsEncodingVersion::V1.wire_code(),
            &[0_u8; 12],
        ),
    };

    let mut f_unknown_ver = base_fields.clone();
    f_unknown_ver[0] = FieldValue::Uint16(99);
    let p_unknown_ver = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: encode_raw_v1_evm_fields(&proof_schema, f_unknown_ver),
    };

    let mut f_bad_ver = base_fields.clone();
    f_bad_ver[0] = FieldValue::Uint16(DeliveryStatementVersion::ChainedSchnorr.wire_code());
    let p_bad_ver = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: encode_raw_v1_evm_fields(&proof_schema, f_bad_ver),
    };

    let mut f_bad_vf = base_fields.clone();
    f_bad_vf[1] = FieldValue::Uint8(VerifierForm::AlternativeDConjunctiveRegimeA.wire_code());
    let p_bad_vf = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: encode_raw_v1_evm_fields(&proof_schema, f_bad_vf),
    };

    let mut f_grant = base_fields.clone();
    f_grant[2] = FieldValue::Uint16(DeliveryPurpose::Grant.wire_code());
    let p_grant = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: encode_raw_v1_evm_fields(&proof_schema, f_grant),
    };

    let mut f_resale = base_fields.clone();
    f_resale[2] = FieldValue::Uint16(DeliveryPurpose::Resale.wire_code());
    let p_resale = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: encode_raw_v1_evm_fields(&proof_schema, f_resale),
    };

    let mut f_zero_t3 = base_fields.clone();
    f_zero_t3[3] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    let p_zero_t3 = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: encode_raw_v1_evm_fields(&proof_schema, f_zero_t3),
    };

    let mut f_mod_scalar = base_fields.clone();
    f_mod_scalar[4] = FieldValue::Bytes32(BLS12_381_SCALAR_MODULUS_BE);
    let p_mod_scalar = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: encode_raw_v1_evm_fields(&proof_schema, f_mod_scalar),
    };

    let mut f_dup_round = base_fields;
    f_dup_round[11] = f_dup_round[9].clone();
    let p_dup_round = DeliveryProofProduct {
        form_descriptor: proof_form,
        encoding: encode_raw_v1_evm_fields(&proof_schema, f_dup_round),
    };

    let wrong_form_stmt =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides::default(),
                ),
            )),
        });
    let cat5_stmt = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        view: None,
    });
    let cat3_proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB),
        view: None,
    });
    let malformed_stmt = DeliveryStatementProduct {
        form_descriptor: stmt_form,
        encoding: Vec::new(),
    };
    let replacement_stmt =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(stmt_form),
            view: Some(DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_statement_view(
                    AlternativeDConjunctiveMintStatementViewOverrides {
                        common: Some(build_delivery_statement_common_context(
                            DeliveryStatementCommonContextOverrides {
                                purpose: Some(DeliveryPurpose::Replacement),
                                ..DeliveryStatementCommonContextOverrides::default()
                            },
                        )),
                        ..AlternativeDConjunctiveMintStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let different_t3_stmt =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(stmt_form),
            view: Some(DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_statement_view(
                    AlternativeDConjunctiveMintStatementViewOverrides {
                        shared_t3_context_digest: Some([0xDD_u8; BYTES64_IDENTIFIER_BYTES]),
                        ..AlternativeDConjunctiveMintStatementViewOverrides::default()
                    },
                ),
            )),
        });

    let standalone_receipt = build_delivery_proof_receipt_params(
        None,
        DeliveryProofReceiptParamsOverrides {
            accepted_form: Some(proof_form),
        },
    );

    // Act
    let r_form_mismatch = valid_pair
        .proof
        .decode_receipt(build_delivery_proof_receipt_params(
            None,
            DeliveryProofReceiptParamsOverrides {
                accepted_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
            },
        ));
    let r_empty = empty_proof.decode_receipt(standalone_receipt);
    let r_ver_zero = ver_zero_proof.decode_receipt(standalone_receipt);
    let r_ver_two = ver_two_proof.decode_receipt(standalone_receipt);
    let r_v1_only = v1_only_proof.decode_receipt(standalone_receipt);
    let r_short = short_proof.decode_receipt(standalone_receipt);
    let r_unknown_ver = p_unknown_ver.decode_receipt(standalone_receipt);
    let r_bad_ver = p_bad_ver.decode_receipt(standalone_receipt);
    let r_bad_vf = p_bad_vf.decode_receipt(standalone_receipt);
    let r_grant = p_grant.decode_receipt(standalone_receipt);
    let r_resale = p_resale.decode_receipt(standalone_receipt);
    let r_zero_t3 = p_zero_t3.decode_receipt(standalone_receipt);
    let r_mod_scalar = p_mod_scalar.decode_receipt(standalone_receipt);
    let r_dup_round = p_dup_round.decode_receipt(standalone_receipt);

    let r_rel_wrong_form = valid_pair
        .proof
        .decode_receipt(build_delivery_proof_receipt_params(
            Some(&wrong_form_stmt),
            DeliveryProofReceiptParamsOverrides {
                accepted_form: Some(proof_form),
            },
        ));
    let r_rel_cross_cat = cat3_proof.decode_receipt(build_delivery_proof_receipt_params(
        Some(&cat5_stmt),
        DeliveryProofReceiptParamsOverrides {
            accepted_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB),
        },
    ));
    let r_rel_malformed_stmt =
        valid_pair
            .proof
            .decode_receipt(build_delivery_proof_receipt_params(
                Some(&malformed_stmt),
                DeliveryProofReceiptParamsOverrides {
                    accepted_form: Some(proof_form),
                },
            ));
    let r_rel_purpose_mismatch =
        valid_pair
            .proof
            .decode_receipt(build_delivery_proof_receipt_params(
                Some(&replacement_stmt),
                DeliveryProofReceiptParamsOverrides {
                    accepted_form: Some(proof_form),
                },
            ));
    let r_rel_t3_mismatch = valid_pair
        .proof
        .decode_receipt(build_delivery_proof_receipt_params(
            Some(&different_t3_stmt),
            DeliveryProofReceiptParamsOverrides {
                accepted_form: Some(proof_form),
            },
        ));
    let r_rel_valid = valid_pair
        .proof
        .decode_receipt(build_delivery_proof_receipt_params(
            Some(&valid_pair.statement),
            DeliveryProofReceiptParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        r_form_mismatch,
        Err(DeliveryStatementsError::DeliveryProofFormMismatch {
            expected_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            actual_form: proof_form,
        })
    );
    assert_eq!(r_empty, Err(DeliveryStatementsError::EmptyProductEncoding));
    assert_eq!(
        r_ver_zero,
        Err(DeliveryStatementsError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        r_ver_two,
        Err(DeliveryStatementsError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        r_v1_only,
        Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 608,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        r_short,
        Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 12,
            }
        ))
    );
    assert_eq!(
        r_unknown_ver,
        Err(DeliveryStatementsError::UnknownU16WireCode {
            domain: DeliveryStatementsDomain::DeliveryStatementVersion,
            wire_code: 99,
        })
    );
    assert_eq!(
        r_bad_ver,
        Err(DeliveryStatementsError::DeliveryStatementVersionMismatch {
            expected_version: DeliveryStatementVersion::AlternativeDConjunctive,
            actual_version: DeliveryStatementVersion::ChainedSchnorr,
        })
    );
    assert_eq!(
        r_bad_vf,
        Err(DeliveryStatementsError::VerifierFormMismatch {
            expected_verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            actual_verifier_form: VerifierForm::AlternativeDConjunctiveRegimeA,
        })
    );
    assert_eq!(
        r_grant,
        Err(
            DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
    assert_eq!(
        r_resale,
        Err(DeliveryStatementsError::PurposeDisallowedForForm {
            purpose: DeliveryPurpose::Resale,
        })
    );
    assert_eq!(
        r_zero_t3,
        Err(DeliveryStatementsError::ZeroSharedT3ContextDigest)
    );
    assert_eq!(
        r_mod_scalar,
        Err(DeliveryStatementsError::NonCanonicalSchnorrScalarModulus {
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
        })
    );
    assert_eq!(
        r_dup_round,
        Err(
            DeliveryStatementsError::DuplicateLnp22RoundChallengeDigest {
                first_round: 0,
                second_round: 2,
            }
        )
    );
    assert_eq!(
        r_rel_wrong_form,
        Err(DeliveryStatementsError::StatementProofRelationMismatch)
    );
    assert_eq!(
        r_rel_cross_cat,
        Err(DeliveryStatementsError::StatementProofRelationMismatch)
    );
    assert_eq!(
        r_rel_malformed_stmt,
        Err(DeliveryStatementsError::EmptyProductEncoding)
    );
    assert_eq!(
        r_rel_purpose_mismatch,
        Err(DeliveryStatementsError::StatementProofRelationMismatch)
    );
    assert_eq!(
        r_rel_t3_mismatch,
        Err(DeliveryStatementsError::StatementProofRelationMismatch)
    );
    let decoded_proof = r_rel_valid.expect("related (statement, proof) pair decodes cleanly");
    assert_eq!(decoded_proof.form_descriptor(), proof_form);
    assert_eq!(decoded_proof.purpose(), DeliveryPurpose::Mint);
} // proof_decode_receipt_enforces_empty_version_wire_header_domain_and_statement_relation_conformance
