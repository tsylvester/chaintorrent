//! Unit tests for `DidDocumentAnchor::decode_receipt` conformance across `OnChainJcsDigest`, `W3cCidRfc9964AkpProfile`, and `W3cCidMultikeyDocument`.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::mock_did_and_tls::{canonical_akp_did_jcs, canonical_multikey_did_jcs};
use super::mock_malformed::encode_versioned_raw_evm_frame;
use super::{
    AkpDidDocumentAnchorViewOverrides, DidDocumentAnchor,
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    DidDocumentAnchorReceiptParamsOverrides, DidDocumentAnchorView, DidKeyAgreementSuiteIdentifier,
    DidVerificationMethodEncoding, KeyCommitmentDomain, KeyCommitmentEncodingVersion,
    KeyCommitmentError, MULTICODEC_MLDSA87_PUB_CODE, MULTICODEC_MLKEM1024_PUB_CODE,
    MultikeyDidDocumentAnchorViewOverrides, ON_CHAIN_DID_DOCUMENT_ANCHOR_ENCODED_BYTES,
    OnChainDidDocumentAnchorViewOverrides, RFC9964_AKP_THUMBPRINT_BYTES, SignatureSchemeId,
    build_akp_did_document_anchor_view, build_did_document_anchor_constructor_params,
    build_did_document_anchor_receipt_params, build_multikey_did_document_anchor_view,
    build_on_chain_did_document_anchor_view,
};

/// Covers: IW-03@v2, S42@v2, XA-01@v2, BRANCH-DID-ANCHOR-DECODE-FORM-MISMATCH, BRANCH-DID-ANCHOR-DECODE-EMPTY-ENCODING, BRANCH-DID-ANCHOR-DECODE-UNSUPPORTED-VERSION, BRANCH-DID-ANCHOR-DECODE-CODEC-REFUSAL@v2, BRANCH-DID-ANCHOR-DECODE-UNKNOWN-WIRE-CODE@v2, BRANCH-DID-ANCHOR-DECODE-DIGEST-SCHEME-OR-ENCODING-REFUSAL@v2, BRANCH-DID-ANCHOR-DECODE-THUMBPRINT-PREFIX-OR-SUITE-REFUSAL@v2, BRANCH-DID-ANCHOR-DECODE-JCS-CONFORMANCE-REFUSAL@v2, BRANCH-DID-ANCHOR-DECODE-VALID@v2
/// Contract: DidDocumentAnchor::decode_receipt refuses form mismatches, empty encodings, unsupported encoding-version tags, EVM ABI framing violations, unknown wire codes, zero digests, non-ML-DSA schemes, encoding mismatches, zero AKP thumbprints, mismatched Multikey prefixes, unsupported suites, invalid UTF-8 JCS, non-canonical JCS, "priv" leaks, mixed representations, and missing claims, and round-trips all three valid forms.
/// Arrange: valid OnChain/AKP/Multikey DidDocumentAnchor products, empty and unsupported-version wire wrappers, V1-only truncated wire wrapper, and V1-prefixed raw ABI frames exercising every decode refusal branch.
/// Act: invoke DidDocumentAnchor::decode_receipt across all branches.
/// Assert: every refusal matches its exact KeyCommitmentError variant via assert_eq! and all three valid products decode to their arranged views.
#[test]
fn did_document_anchor_decode_receipt_enforces_wire_codes_utf8_and_jcs_profile_invariants() {
    // Arrange
    let on_chain_view = DidDocumentAnchorView::OnChainJcsDigest(
        build_on_chain_did_document_anchor_view(OnChainDidDocumentAnchorViewOverrides::default()),
    );
    let akp_view = DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
        build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides::default()),
    );
    let multikey_view = DidDocumentAnchorView::W3cCidMultikeyDocument(
        build_multikey_did_document_anchor_view(MultikeyDidDocumentAnchorViewOverrides::default()),
    );
    let on_chain_product = DidDocumentAnchor::try_new(
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
            view: Some(on_chain_view.clone()),
        }),
    )
    .expect("valid on-chain");
    let akp_product = DidDocumentAnchor::try_new(build_did_document_anchor_constructor_params(
        DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(akp_view.clone()),
        },
    ))
    .expect("valid akp");
    let multikey_product = DidDocumentAnchor::try_new(
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument),
            view: Some(multikey_view.clone()),
        }),
    )
    .expect("valid multikey");

    let akp_schema = DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile
        .schema()
        .expect("akp schema");
    let multi_schema = DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument
        .schema()
        .expect("multi schema");
    let digest = [0x87_u8; BYTES64_IDENTIFIER_BYTES];
    let thumb = [0x98_u8; RFC9964_AKP_THUMBPRINT_BYTES];
    let zero64 = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let mldsa87 = SignatureSchemeId::MlDsa87.wire_code();
    let enc_akp = DidVerificationMethodEncoding::JsonWebKeyAkp.wire_code();
    let enc_multi = DidVerificationMethodEncoding::Multikey.wire_code();
    let suite_ok = DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026.wire_code();
    let valid_akp_bytes = canonical_akp_did_jcs(SignatureSchemeId::MlDsa87, "Pub").into_bytes();
    let valid_multi_bytes = canonical_multikey_did_jcs("zKey").into_bytes();

    let raw_empty = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        encoding: Vec::new(),
    };
    let raw_bad_version = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        encoding: vec![0_u8; ON_CHAIN_DID_DOCUMENT_ANCHOR_ENCODED_BYTES],
    };
    let raw_truncated = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        encoding: vec![KeyCommitmentEncodingVersion::V1.wire_code()],
    };
    let raw_unknown_scheme = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(0),
                FieldValue::Uint8(enc_akp),
                FieldValue::Bytes64(thumb),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(valid_akp_bytes.clone()),
            ],
        ),
    };
    let raw_unknown_suite = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_akp),
                FieldValue::Bytes64(thumb),
                FieldValue::Uint8(9),
                FieldValue::Bytes(valid_akp_bytes.clone()),
            ],
        ),
    };
    let raw_zero_digest = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(zero64),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_akp),
                FieldValue::Bytes64(thumb),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(valid_akp_bytes.clone()),
            ],
        ),
    };
    let raw_bad_scheme = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(SignatureSchemeId::Secp256k1.wire_code()),
                FieldValue::Uint8(enc_akp),
                FieldValue::Bytes64(thumb),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(valid_akp_bytes.clone()),
            ],
        ),
    };
    let raw_enc_mismatch = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_multi),
                FieldValue::Bytes64(thumb),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(valid_akp_bytes.clone()),
            ],
        ),
    };
    let raw_zero_thumb = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_akp),
                FieldValue::Bytes64(zero64),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(valid_akp_bytes.clone()),
            ],
        ),
    };
    let raw_bad_prefix = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
        encoding: encode_versioned_raw_evm_frame(
            &multi_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_multi),
                FieldValue::Uint16(MULTICODEC_MLKEM1024_PUB_CODE),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(valid_multi_bytes.clone()),
            ],
        ),
    };
    let raw_bad_suite = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
        encoding: encode_versioned_raw_evm_frame(
            &multi_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_multi),
                FieldValue::Uint16(MULTICODEC_MLDSA87_PUB_CODE),
                FieldValue::Uint8(DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024.wire_code()),
                FieldValue::Bytes(valid_multi_bytes),
            ],
        ),
    };
    let raw_invalid_utf8 = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_akp),
                FieldValue::Bytes64(thumb),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(vec![0xFF_u8; 6]),
            ],
        ),
    };
    let raw_non_canonical = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_akp),
                FieldValue::Bytes64(thumb),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(b"{ }".to_vec()),
            ],
        ),
    };
    let raw_priv = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_akp),
                FieldValue::Bytes64(thumb),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(b"{\"priv\":\"leak\"}".to_vec()),
            ],
        ),
    };
    let raw_mixed = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
        encoding: encode_versioned_raw_evm_frame(
            &multi_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_multi),
                FieldValue::Uint16(MULTICODEC_MLDSA87_PUB_CODE),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(b"{\"publicKeyJwk\":{},\"publicKeyMultibase\":\"z1\"}".to_vec()),
            ],
        ),
    };
    let raw_missing_claims = DidDocumentAnchor {
        form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        encoding: encode_versioned_raw_evm_frame(
            &akp_schema,
            vec![
                FieldValue::Bytes64(digest),
                FieldValue::Uint16(mldsa87),
                FieldValue::Uint8(enc_akp),
                FieldValue::Bytes64(thumb),
                FieldValue::Uint8(suite_ok),
                FieldValue::Bytes(b"{}".to_vec()),
            ],
        ),
    };

    let on_chain_receipt =
        build_did_document_anchor_receipt_params(DidDocumentAnchorReceiptParamsOverrides {
            accepted_form: Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
        });
    let akp_receipt =
        build_did_document_anchor_receipt_params(DidDocumentAnchorReceiptParamsOverrides {
            accepted_form: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
        });
    let multi_receipt =
        build_did_document_anchor_receipt_params(DidDocumentAnchorReceiptParamsOverrides {
            accepted_form: Some(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument),
        });

    // Act
    let mismatch_err = on_chain_product.decode_receipt(akp_receipt);
    let empty_err = raw_empty.decode_receipt(on_chain_receipt);
    let bad_ver_err = raw_bad_version.decode_receipt(on_chain_receipt);
    let codec_err = raw_truncated.decode_receipt(on_chain_receipt);
    let unknown_scheme_err = raw_unknown_scheme.decode_receipt(akp_receipt);
    let unknown_suite_err = raw_unknown_suite.decode_receipt(akp_receipt);
    let zero_digest_err = raw_zero_digest.decode_receipt(akp_receipt);
    let bad_scheme_err = raw_bad_scheme.decode_receipt(akp_receipt);
    let enc_mismatch_err = raw_enc_mismatch.decode_receipt(akp_receipt);
    let zero_thumb_err = raw_zero_thumb.decode_receipt(akp_receipt);
    let bad_prefix_err = raw_bad_prefix.decode_receipt(multi_receipt);
    let bad_suite_err = raw_bad_suite.decode_receipt(multi_receipt);
    let utf8_err = raw_invalid_utf8.decode_receipt(akp_receipt);
    let non_canon_err = raw_non_canonical.decode_receipt(akp_receipt);
    let priv_err = raw_priv.decode_receipt(akp_receipt);
    let mixed_err = raw_mixed.decode_receipt(multi_receipt);
    let missing_err = raw_missing_claims.decode_receipt(akp_receipt);

    // Assert
    assert_eq!(
        mismatch_err,
        Err(KeyCommitmentError::DidDocumentAnchorFormMismatch {
            expected_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            actual_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        })
    );
    assert_eq!(empty_err, Err(KeyCommitmentError::EmptyProductEncoding));
    assert_eq!(
        bad_ver_err,
        Err(KeyCommitmentError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        codec_err,
        Err(KeyCommitmentError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 64,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        unknown_scheme_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::SignatureScheme,
            wire_code: 0,
        })
    );
    assert_eq!(
        unknown_suite_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::DidKeyAgreementSuite,
            wire_code: 9,
        })
    );
    assert_eq!(
        zero_digest_err,
        Err(KeyCommitmentError::ZeroDidDocumentAnchorDigest)
    );
    assert_eq!(
        bad_scheme_err,
        Err(KeyCommitmentError::InvalidDidAuthenticationScheme {
            scheme_id: SignatureSchemeId::Secp256k1,
        })
    );
    assert_eq!(
        enc_mismatch_err,
        Err(KeyCommitmentError::DidVerificationMethodEncodingMismatch {
            expected_encoding: DidVerificationMethodEncoding::JsonWebKeyAkp,
            actual_encoding: DidVerificationMethodEncoding::Multikey,
        })
    );
    assert_eq!(
        zero_thumb_err,
        Err(KeyCommitmentError::ZeroRfc9964AkpThumbprint)
    );
    assert_eq!(
        bad_prefix_err,
        Err(KeyCommitmentError::InvalidMultikeyMulticodecPrefix {
            scheme_id: SignatureSchemeId::MlDsa87,
            expected_prefix: MULTICODEC_MLDSA87_PUB_CODE,
            actual_prefix: MULTICODEC_MLKEM1024_PUB_CODE,
        })
    );
    assert_eq!(
        bad_suite_err,
        Err(KeyCommitmentError::UnsupportedDidKeyAgreementSuite {
            actual_suite: DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024,
        })
    );
    assert_eq!(
        utf8_err,
        Err(KeyCommitmentError::InvalidDidDocumentJcsUtf8 { byte_length: 6 })
    );
    assert_eq!(
        non_canon_err,
        Err(KeyCommitmentError::NonCanonicalDidDocumentJcs { byte_length: 3 })
    );
    assert_eq!(
        priv_err,
        Err(KeyCommitmentError::DidDocumentContainsPrivateKeyMaterial)
    );
    assert_eq!(
        mixed_err,
        Err(KeyCommitmentError::DidVerificationMethodMixesRepresentations)
    );
    assert_eq!(
        missing_err,
        Err(KeyCommitmentError::DidDocumentMissingRequiredProfileClaims)
    );
    assert_eq!(
        on_chain_product.decode_receipt(on_chain_receipt),
        Ok(on_chain_view)
    );
    assert_eq!(akp_product.decode_receipt(akp_receipt), Ok(akp_view));
    assert_eq!(
        multikey_product.decode_receipt(multi_receipt),
        Ok(multikey_view)
    );
} // did_document_anchor_decode_receipt_enforces_wire_codes_utf8_and_jcs_profile_invariants
