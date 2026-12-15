//! Unit tests for [`DeliveryStatementProduct::decode_receipt`] across form mismatch, empty/version refusal, `EvmAbiCodec` truncation/wire refusal, header and purpose refusal, identity/root/transition refusal, and embedded sub-frame conformance refusal and success branches.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    CredentialForm, CredentialFormsDomain, CredentialFormsError, IdentityScope,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, ENCODING_VERSION_TAG_BYTES,
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use crate::envelope_and_pop_forms::EnvelopeFormsError;
use crate::key_commitment::{KeyCommitmentError, SignatureSchemeId};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::mock_malformed::{
    decode_raw_subframe_v1_evm_fields, decode_raw_v1_evm_fields, encode_raw_subframe_v1_evm_fields,
    encode_raw_v1_evm_fields, prepend_wire_version,
};
use super::{
    DeliveryPurpose, DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementReceiptParamsOverrides, DeliveryStatementVersion,
    DeliveryStatementsDomain, DeliveryStatementsEncodingVersion, DeliveryStatementsError,
    VerifierForm, build_delivery_statement_product, build_delivery_statement_receipt_params,
};

/// Covers: CD-01@v2, CD-02@v2, CR-09@v2, S32@v2, XA-01@v2, BRANCH-STATEMENT-DECODE-FORM-MISMATCH@v2, BRANCH-STATEMENT-DECODE-EMPTY-ENCODING, BRANCH-STATEMENT-DECODE-UNSUPPORTED-VERSION, BRANCH-STATEMENT-DECODE-CODEC-REFUSAL@v2, BRANCH-STATEMENT-DECODE-HEADER-OR-PURPOSE-REFUSAL@v2
/// Contract: DeliveryStatementProduct::decode_receipt refuses mismatched accepted_form before wire decoding, refuses empty 0-byte buffers with EmptyProductEncoding and unrecognized leading version bytes (0 or >= 2) with UnsupportedEncodingVersion, surfaces TruncatedHeader on 1-byte [1] empty ABI slices and TruncatedField on V1-prefixed truncated head slices via EvmAbiCodec, and refuses unknown or descriptor-contradicting header wire codes (including Cat5/Cat3 disagreements), incompatible chain-addressing widths, and disallowed purposes.
/// Arrange: valid ChainedSchnorrBls12_381AssetMint, UnchainedLnp22Cat5RegimeBAsset, and ChainedSchnorrBls12_381EntitlementTransfer statements, empty 0-byte, version-0, version-2, 1-byte [1], and 17-byte [1, 0..16] statement wrappers, and eleven V1-prefixed wire-mutated statement wrappers (unknown version 0, mismatched version UnchainedLnp22, unknown verifier 9, mismatched verifier BN254, cross-category Cat3 verifier on Cat5 statement, unknown credential 99, mismatched credential Entitlement, mismatched scope Entitlement, Grant under Entitlement, Resale under AssetMint, and EvmBytes20+ProtocolBytes64 width mismatch).
/// Act: invoke decode_receipt across all arranged statement wrappers.
/// Assert: each call returns the exact whole expected DeliveryStatementsError variant.
#[test]
fn statement_decode_receipt_refuses_form_mismatch_empty_version_codec_and_header_or_purpose_violations()
 {
    // Arrange
    let form = DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint;
    let schema = form.schema().expect("statement schema");
    let valid_stmt =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let base_fields = decode_raw_v1_evm_fields(&schema, &valid_stmt.encoding);
    let valid_abi = &valid_stmt.encoding[ENCODING_VERSION_TAG_BYTES..];

    let empty_stmt = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: Vec::new(),
    };
    let ver_zero_stmt = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: prepend_wire_version(0_u8, valid_abi),
    };
    let ver_two_stmt = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: prepend_wire_version(2_u8, valid_abi),
    };
    let v1_only_stmt = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: vec![DeliveryStatementsEncodingVersion::V1.wire_code()],
    };
    let short_head_stmt = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: prepend_wire_version(
            DeliveryStatementsEncodingVersion::V1.wire_code(),
            &[0_u8; 16],
        ),
    };

    let mut f_unknown_ver = base_fields.clone();
    f_unknown_ver[0] = FieldValue::Uint16(0);
    let s_unknown_ver = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_unknown_ver),
    };

    let mut f_bad_ver = base_fields.clone();
    f_bad_ver[0] = FieldValue::Uint16(DeliveryStatementVersion::UnchainedLnp22.wire_code());
    let s_bad_ver = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_ver),
    };

    let mut f_unknown_vf = base_fields.clone();
    f_unknown_vf[1] = FieldValue::Uint8(9);
    let s_unknown_vf = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_unknown_vf),
    };

    let mut f_bad_vf = base_fields.clone();
    f_bad_vf[1] = FieldValue::Uint8(VerifierForm::SchnorrBn254G2FirstMessage.wire_code());
    let s_bad_vf = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_vf),
    };

    let cat5_form = DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset;
    let cat5_schema = cat5_form.schema().expect("cat5 statement schema");
    let cat5_stmt = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(cat5_form),
        view: None,
    });
    let mut f_cat5_with_cat3_vf = decode_raw_v1_evm_fields(&cat5_schema, &cat5_stmt.encoding);
    f_cat5_with_cat3_vf[1] = FieldValue::Uint8(VerifierForm::Lnp22VeCat3RegimeB.wire_code());
    let s_cat5_with_cat3_vf = DeliveryStatementProduct {
        form_descriptor: cat5_form,
        encoding: encode_raw_v1_evm_fields(&cat5_schema, f_cat5_with_cat3_vf),
    };

    let mut f_unknown_cf = base_fields.clone();
    f_unknown_cf[2] = FieldValue::Uint8(99);
    let s_unknown_cf = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_unknown_cf),
    };

    let mut f_bad_cf = base_fields.clone();
    f_bad_cf[2] = FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Entitlement.wire_code());
    let s_bad_cf = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_cf),
    };

    let mut f_bad_scope = base_fields.clone();
    f_bad_scope[3] = FieldValue::Uint8(IdentityScope::Entitlement.wire_code());
    let s_bad_scope = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_scope),
    };

    let mut f_bad_purpose = base_fields.clone();
    f_bad_purpose[4] = FieldValue::Uint16(DeliveryPurpose::Resale.wire_code());
    let s_bad_purpose = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_purpose),
    };

    let mut f_bad_widths = base_fields;
    f_bad_widths[12] = FieldValue::Uint8(EntitlementIdFormDescriptor::ProtocolBytes64.wire_code());
    let s_bad_widths = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_widths),
    };

    let ent_tx_form = DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer;
    let ent_tx_schema = ent_tx_form.schema().expect("entitlement transfer schema");
    let ent_tx_stmt =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(ent_tx_form),
            view: None,
        });
    let mut f_ent_grant = decode_raw_v1_evm_fields(&ent_tx_schema, &ent_tx_stmt.encoding);
    f_ent_grant[4] = FieldValue::Uint16(DeliveryPurpose::Grant.wire_code());
    let s_ent_grant = DeliveryStatementProduct {
        form_descriptor: ent_tx_form,
        encoding: encode_raw_v1_evm_fields(&ent_tx_schema, f_ent_grant),
    };

    let receipt =
        build_delivery_statement_receipt_params(DeliveryStatementReceiptParamsOverrides {
            accepted_form: Some(form),
        });

    // Act
    let r_form_mismatch = valid_stmt.decode_receipt(build_delivery_statement_receipt_params(
        DeliveryStatementReceiptParamsOverrides {
            accepted_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        },
    ));
    let r_empty = empty_stmt.decode_receipt(receipt);
    let r_ver_zero = ver_zero_stmt.decode_receipt(receipt);
    let r_ver_two = ver_two_stmt.decode_receipt(receipt);
    let r_v1_only = v1_only_stmt.decode_receipt(receipt);
    let r_short = short_head_stmt.decode_receipt(receipt);
    let r_unknown_ver = s_unknown_ver.decode_receipt(receipt);
    let r_bad_ver = s_bad_ver.decode_receipt(receipt);
    let r_unknown_vf = s_unknown_vf.decode_receipt(receipt);
    let r_bad_vf = s_bad_vf.decode_receipt(receipt);
    let r_cat5_cat3_vf = s_cat5_with_cat3_vf.decode_receipt(
        build_delivery_statement_receipt_params(DeliveryStatementReceiptParamsOverrides {
            accepted_form: Some(cat5_form),
        }),
    );
    let r_unknown_cf = s_unknown_cf.decode_receipt(receipt);
    let r_bad_cf = s_bad_cf.decode_receipt(receipt);
    let r_bad_scope = s_bad_scope.decode_receipt(receipt);
    let r_bad_purpose = s_bad_purpose.decode_receipt(receipt);
    let r_bad_widths = s_bad_widths.decode_receipt(receipt);
    let r_ent_grant = s_ent_grant.decode_receipt(build_delivery_statement_receipt_params(
        DeliveryStatementReceiptParamsOverrides {
            accepted_form: Some(ent_tx_form),
        },
    ));

    // Assert
    assert_eq!(
        r_form_mismatch,
        Err(DeliveryStatementsError::DeliveryStatementFormMismatch {
            expected_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            actual_form: form,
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
                needed_bytes: 896,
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
                remaining_bytes: 16,
            }
        ))
    );
    assert_eq!(
        r_unknown_ver,
        Err(DeliveryStatementsError::UnknownU16WireCode {
            domain: DeliveryStatementsDomain::DeliveryStatementVersion,
            wire_code: 0,
        })
    );
    assert_eq!(
        r_bad_ver,
        Err(DeliveryStatementsError::DeliveryStatementVersionMismatch {
            expected_version: DeliveryStatementVersion::ChainedSchnorr,
            actual_version: DeliveryStatementVersion::UnchainedLnp22,
        })
    );
    assert_eq!(
        r_unknown_vf,
        Err(DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::VerifierForm,
            wire_code: 9,
        })
    );
    assert_eq!(
        r_bad_vf,
        Err(DeliveryStatementsError::VerifierFormMismatch {
            expected_verifier_form: VerifierForm::SchnorrG2Direct,
            actual_verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
        })
    );
    assert_eq!(
        r_cat5_cat3_vf,
        Err(DeliveryStatementsError::VerifierFormMismatch {
            expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            actual_verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        })
    );
    assert_eq!(
        r_unknown_cf,
        Err(DeliveryStatementsError::CredentialForms(
            CredentialFormsError::UnknownWireCode {
                domain: CredentialFormsDomain::CredentialForm,
                wire_code: 99,
            }
        ))
    );
    assert_eq!(
        r_bad_cf,
        Err(DeliveryStatementsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBls12_381Asset,
            actual_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        })
    );
    assert_eq!(
        r_bad_scope,
        Err(DeliveryStatementsError::IdentityScopeMismatch {
            expected_scope: IdentityScope::Asset,
            actual_scope: IdentityScope::Entitlement,
        })
    );
    assert_eq!(
        r_bad_purpose,
        Err(DeliveryStatementsError::PurposeDisallowedForForm {
            purpose: DeliveryPurpose::Resale,
        })
    );
    assert_eq!(
        r_bad_widths,
        Err(
            DeliveryStatementsError::IncompatiblePrincipalAndEntitlementWidths {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            }
        )
    );
    assert_eq!(
        r_ent_grant,
        Err(
            DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
} // statement_decode_receipt_refuses_form_mismatch_empty_version_codec_and_header_or_purpose_violations

/// Covers: CD-01@v2, CD-02@v2, CR-09@v2, S32@v2, XA-01@v2, BRANCH-STATEMENT-DECODE-IDENTITY-ROOT-OR-TRANSITION-REFUSAL@v2, BRANCH-STATEMENT-DECODE-SUBFRAME-OR-BINDING-REFUSAL@v2, BRANCH-STATEMENT-DECODE-VALID@v2
/// Contract: DeliveryStatementProduct::decode_receipt refuses interior principal/entitlement byte widths, zeroed identities/roots/anchors/digests, non-ML-DSA-87 PQ anchors, invalid transitions, unsupported EnvelopeFormsEncodingVersion sub-frame tags, non-canonical sub-frames, malformed sub-frames, suite/parameter-set binding mismatches, and unchanged chained envelopes, while decoding valid Alternative D transfer statements cleanly.
/// Arrange: valid AlternativeDConjunctiveRegimeBTransfer statement and fifteen V1-prefixed mutated wire wrappers (37B principal, 45B entitlement, zero suite_id, zero asset_root, Secp256k1 pq_anchor_scheme, zero shared_t3_context_digest, zero previous_envelope_digest, invalid interval 2->5, unsupported EnvelopeFormsEncodingVersion 0 on embedded public-key sub-frame, non-canonical embedded public-key sub-frame tag, 1-byte trailing misaligned sub-frame bytes, zeroed public-key component inside sub-frame, mismatched suite_id in public key, mismatched parameter_set_digest in envelope, and replayed previous_envelope == new_envelope).
/// Act: invoke decode_receipt across the valid AlternativeDConjunctiveRegimeBTransfer statement and all fifteen mutated wire wrappers.
/// Assert: the valid Alternative D transfer statement decodes cleanly and every mutated wrapper returns its exact whole DeliveryStatementsError variant.
#[test]
fn statement_decode_receipt_enforces_identity_root_transition_and_subframe_invariants_and_decodes_valid_transfer()
 {
    // Arrange
    let form = DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer;
    let schema = form.schema().expect("alt-d transfer schema");
    let valid_stmt =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let base_fields = decode_raw_v1_evm_fields(&schema, &valid_stmt.encoding);
    let receipt =
        build_delivery_statement_receipt_params(DeliveryStatementReceiptParamsOverrides {
            accepted_form: Some(form),
        });

    let mut f_bad_prin_len = base_fields.clone();
    f_bad_prin_len[8] = FieldValue::Bytes(vec![0x31_u8; 37]);
    let s_bad_prin_len = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_prin_len),
    };

    let mut f_bad_ent_len = base_fields.clone();
    f_bad_ent_len[13] = FieldValue::Bytes(vec![0x41_u8; 45]);
    let s_bad_ent_len = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_ent_len),
    };

    let mut f_zero_suite = base_fields.clone();
    f_zero_suite[5] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    let s_zero_suite = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_zero_suite),
    };

    let mut f_zero_root = base_fields.clone();
    f_zero_root[10] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    let s_zero_root = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_zero_root),
    };

    let mut f_secp_pq = base_fields.clone();
    f_secp_pq[19] = FieldValue::Uint16(SignatureSchemeId::Secp256k1.wire_code());
    let s_secp_pq = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_secp_pq),
    };

    let mut f_zero_t3 = base_fields.clone();
    f_zero_t3[22] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    let s_zero_t3 = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_zero_t3),
    };

    let mut f_zero_prev_digest = base_fields.clone();
    f_zero_prev_digest[25] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    let s_zero_prev_digest = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_zero_prev_digest),
    };

    let mut f_bad_interval = base_fields.clone();
    f_bad_interval[15] = FieldValue::Uint64(2);
    f_bad_interval[16] = FieldValue::Uint64(5);
    let s_bad_interval = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_interval),
    };

    let FieldValue::Bytes(author_pk_bytes) = &base_fields[23] else {
        panic!("field 23 is author_pk sub-frame");
    };
    let mut bad_ver_pk = author_pk_bytes.clone();
    bad_ver_pk[0] = 0_u8;
    let mut f_bad_sub_ver = base_fields.clone();
    f_bad_sub_ver[23] = FieldValue::Bytes(bad_ver_pk);
    let s_bad_sub_ver = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_bad_sub_ver),
    };

    let pk_schema = form
        .recipient_public_key_form()
        .schema()
        .expect("alt-d pk schema");
    let mut pk_fields_non_canon = decode_raw_subframe_v1_evm_fields(&pk_schema, author_pk_bytes);
    pk_fields_non_canon[0] = FieldValue::Uint8(0xFE);
    let mut f_non_canonical_sub = base_fields.clone();
    f_non_canonical_sub[23] = FieldValue::Bytes(encode_raw_subframe_v1_evm_fields(
        &pk_schema,
        pk_fields_non_canon,
    ));
    let s_non_canonical_sub = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_non_canonical_sub),
    };

    let mut misaligned_sub = author_pk_bytes.clone();
    misaligned_sub.push(0xAA);
    let mut f_codec_sub = base_fields.clone();
    f_codec_sub[23] = FieldValue::Bytes(misaligned_sub);
    let s_codec_sub = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_codec_sub),
    };

    let mut pk_fields_zero_seed = decode_raw_subframe_v1_evm_fields(&pk_schema, author_pk_bytes);
    pk_fields_zero_seed[2] = FieldValue::Bytes32([0_u8; 32]);
    let mut f_zero_pk_comp = base_fields.clone();
    f_zero_pk_comp[23] = FieldValue::Bytes(encode_raw_subframe_v1_evm_fields(
        &pk_schema,
        pk_fields_zero_seed,
    ));
    let s_zero_pk_comp = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_zero_pk_comp),
    };

    let mut pk_fields_bad_suite = decode_raw_subframe_v1_evm_fields(&pk_schema, author_pk_bytes);
    pk_fields_bad_suite[1] = FieldValue::Bytes64([0xEE_u8; BYTES64_IDENTIFIER_BYTES]);
    let mut f_pk_suite_mismatch = base_fields.clone();
    f_pk_suite_mismatch[23] = FieldValue::Bytes(encode_raw_subframe_v1_evm_fields(
        &pk_schema,
        pk_fields_bad_suite,
    ));
    let s_pk_suite_mismatch = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_pk_suite_mismatch),
    };

    let FieldValue::Bytes(new_env_bytes) = &base_fields[27] else {
        panic!("field 27 is new_envelope sub-frame");
    };
    let env_schema = form.envelope_form().schema().expect("alt-d env schema");
    let mut env_fields_bad_digest = decode_raw_subframe_v1_evm_fields(&env_schema, new_env_bytes);
    env_fields_bad_digest[2] = FieldValue::Bytes64([0xEF_u8; BYTES64_IDENTIFIER_BYTES]);
    let mut f_env_digest_mismatch = base_fields.clone();
    f_env_digest_mismatch[27] = FieldValue::Bytes(encode_raw_subframe_v1_evm_fields(
        &env_schema,
        env_fields_bad_digest,
    ));
    let s_env_digest_mismatch = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_env_digest_mismatch),
    };

    let mut f_unchanged_env = base_fields;
    f_unchanged_env[26] = f_unchanged_env[27].clone();
    let s_unchanged_env = DeliveryStatementProduct {
        form_descriptor: form,
        encoding: encode_raw_v1_evm_fields(&schema, f_unchanged_env),
    };

    // Act
    let r_valid = valid_stmt.decode_receipt(receipt);
    let r_prin_len = s_bad_prin_len.decode_receipt(receipt);
    let r_ent_len = s_bad_ent_len.decode_receipt(receipt);
    let r_zero_suite = s_zero_suite.decode_receipt(receipt);
    let r_zero_root = s_zero_root.decode_receipt(receipt);
    let r_secp_pq = s_secp_pq.decode_receipt(receipt);
    let r_zero_t3 = s_zero_t3.decode_receipt(receipt);
    let r_zero_prev = s_zero_prev_digest.decode_receipt(receipt);
    let r_bad_int = s_bad_interval.decode_receipt(receipt);
    let r_bad_sub_ver = s_bad_sub_ver.decode_receipt(receipt);
    let r_non_canon = s_non_canonical_sub.decode_receipt(receipt);
    let r_codec_sub = s_codec_sub.decode_receipt(receipt);
    let r_zero_pk = s_zero_pk_comp.decode_receipt(receipt);
    let r_pk_suite = s_pk_suite_mismatch.decode_receipt(receipt);
    let r_env_digest = s_env_digest_mismatch.decode_receipt(receipt);
    let r_unchanged = s_unchanged_env.decode_receipt(receipt);

    // Assert
    let decoded_view = r_valid.expect("valid Alternative D transfer statement decodes");
    assert_eq!(decoded_view.form_descriptor(), form);
    assert_eq!(decoded_view.purpose(), DeliveryPurpose::Resale);

    assert_eq!(
        r_prin_len,
        Err(DeliveryStatementsError::InvalidPrincipalByteWidth {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            actual_bytes: 37,
        })
    );
    assert_eq!(
        r_ent_len,
        Err(DeliveryStatementsError::InvalidEntitlementByteWidth {
            form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
            actual_bytes: 45,
        })
    );
    assert_eq!(
        r_zero_suite,
        Err(DeliveryStatementsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroCompatibilitySuiteId
        ))
    );
    assert_eq!(
        r_zero_root,
        Err(DeliveryStatementsError::MerkleCommitment(
            MerkleCommitmentError::AllZeroMerkleRoot {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            }
        ))
    );
    assert_eq!(
        r_secp_pq,
        Err(DeliveryStatementsError::KeyCommitment(
            KeyCommitmentError::NonMlDsa87PqAnchorScheme {
                actual_scheme: SignatureSchemeId::Secp256k1,
            }
        ))
    );
    assert_eq!(
        r_zero_t3,
        Err(DeliveryStatementsError::ZeroSharedT3ContextDigest)
    );
    assert_eq!(
        r_zero_prev,
        Err(DeliveryStatementsError::ZeroPreviousEnvelopeDigest)
    );
    assert_eq!(
        r_bad_int,
        Err(DeliveryStatementsError::IntervalTransitionViolation {
            purpose: DeliveryPurpose::Resale,
            old_interval: 2,
            new_interval: 5,
        })
    );
    assert_eq!(
        r_bad_sub_ver,
        Err(DeliveryStatementsError::EnvelopeForms(
            EnvelopeFormsError::UnsupportedEncodingVersion { wire_code: 0 }
        ))
    );
    assert_eq!(
        r_non_canon,
        Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe)
    );
    assert_eq!(
        r_codec_sub,
        Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::TrailingBytes { trailing_bytes: 1 }
        ))
    );
    assert_eq!(
        r_zero_pk,
        Err(DeliveryStatementsError::EnvelopeForms(
            EnvelopeFormsError::ZeroPublicKeyComponent
        ))
    );
    assert_eq!(
        r_pk_suite,
        Err(DeliveryStatementsError::PublicKeySuiteMismatch)
    );
    assert_eq!(
        r_env_digest,
        Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch)
    );
    assert_eq!(
        r_unchanged,
        Err(DeliveryStatementsError::UnchangedChainedEnvelope)
    );
} // statement_decode_receipt_enforces_identity_root_transition_and_subframe_invariants_and_decodes_valid_transfer
