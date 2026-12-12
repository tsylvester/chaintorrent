//! Unit tests for `DidDocumentAnchor::try_new` and `DidDocumentAnchor::form_descriptor` across `OnChainJcsDigest`, `W3cCidRfc9964AkpProfile`, and `W3cCidMultikeyDocument`.

#![allow(clippy::expect_used, clippy::panic)]

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::mock_did_and_tls::canonical_akp_did_jcs;
use super::{
    AkpDidDocumentAnchorViewOverrides, DidDocumentAnchor,
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    DidDocumentAnchorView, DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding,
    KeyCommitmentError, MULTICODEC_MLDSA65_PUB_CODE, MULTICODEC_MLDSA87_PUB_CODE,
    MultikeyDidDocumentAnchorViewOverrides, ON_CHAIN_DID_DOCUMENT_ANCHOR_ENCODED_BYTES,
    OnChainDidDocumentAnchorViewOverrides, RFC9964_AKP_THUMBPRINT_BYTES, SignatureSchemeId,
    build_akp_did_document_anchor_view, build_did_document_anchor_constructor_params,
    build_multikey_did_document_anchor_view, build_on_chain_did_document_anchor_view,
};

/// Covers: IW-03, S42, XA-01, BRANCH-DID-ANCHOR-ENCODE-FORM-MISMATCH, BRANCH-DID-ANCHOR-ENCODE-ZERO-DIGEST-REFUSAL, BRANCH-DID-ANCHOR-ENCODE-SCHEME-OR-ENCODING-REFUSAL, BRANCH-DID-ANCHOR-ENCODE-THUMBPRINT-PREFIX-OR-SUITE-REFUSAL, BRANCH-DID-ANCHOR-ENCODE-JCS-CONFORMANCE-REFUSAL, BRANCH-DID-ANCHOR-ENCODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: DidDocumentAnchor::try_new enforces form-view agreement, non-zero bytes64 anchor digest, {MlDsa87, MlDsa65} authentication schemes, matching verification-method encoding, non-zero RFC 9964 AKP thumbprints, matching 0x1212/0x1211 Multikey prefixes, ChainTorrentModuleLweEnvelopeKey2026 key agreement, and whitespace-free sorted RFC 8785 JCS JSON without "priv", mixed representations, or missing claims.
/// Arrange: form-mismatched params, zero digests, Ed25519 scheme, mismatched encodings, zero AKP thumbprint, mismatched multicodec prefixes, MultikeyMlKem1024 suite, whitespace/unsorted JCS, "priv"-leaking JCS, mixed publicKeyJwk+publicKeyMultibase JCS, missing-claims "{}" JCS, and valid OnChain/AKP/Multikey views.
/// Act: invoke DidDocumentAnchor::try_new and form_descriptor across all cases.
/// Assert: every invalid case returns its exact KeyCommitmentError variant via assert_eq! and all three valid forms construct with matching form_descriptor.
#[test]
fn did_document_anchor_try_new_enforces_w3c_cid_rfc9964_metadata_and_jcs_conformance() {
    // Arrange
    let on_chain_valid = DidDocumentAnchorView::OnChainJcsDigest(
        build_on_chain_did_document_anchor_view(OnChainDidDocumentAnchorViewOverrides::default()),
    );
    let akp_valid = DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
        build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides {
            authentication_scheme: Some(SignatureSchemeId::MlDsa65),
            jcs_canonical_utf8_json: Some(canonical_akp_did_jcs(
                SignatureSchemeId::MlDsa65,
                "Akp65Pub",
            )),
            ..AkpDidDocumentAnchorViewOverrides::default()
        }),
    );
    let multikey_valid = DidDocumentAnchorView::W3cCidMultikeyDocument(
        build_multikey_did_document_anchor_view(MultikeyDidDocumentAnchorViewOverrides::default()),
    );

    let mismatch_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(on_chain_valid.clone()),
        });
    let zero_digest_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
            view: Some(DidDocumentAnchorView::OnChainJcsDigest(
                build_on_chain_did_document_anchor_view(OnChainDidDocumentAnchorViewOverrides {
                    jcs_anchor_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        });
    let bad_scheme_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides {
                    authentication_scheme: Some(SignatureSchemeId::Ed25519),
                    ..AkpDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });
    let encoding_mismatch_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides {
                    verification_method_encoding: Some(DidVerificationMethodEncoding::Multikey),
                    ..AkpDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });
    let zero_thumbprint_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides {
                    akp_sha512_thumbprint: Some([0_u8; RFC9964_AKP_THUMBPRINT_BYTES]),
                    ..AkpDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });
    let bad_prefix_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument),
            view: Some(DidDocumentAnchorView::W3cCidMultikeyDocument(
                build_multikey_did_document_anchor_view(MultikeyDidDocumentAnchorViewOverrides {
                    authentication_scheme: Some(SignatureSchemeId::MlDsa87),
                    multicodec_prefix: Some(MULTICODEC_MLDSA65_PUB_CODE),
                    ..MultikeyDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });
    let bad_suite_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument),
            view: Some(DidDocumentAnchorView::W3cCidMultikeyDocument(
                build_multikey_did_document_anchor_view(MultikeyDidDocumentAnchorViewOverrides {
                    key_agreement_suite: Some(DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024),
                    ..MultikeyDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });
    let whitespace_jcs = "{ \"id\": \"did:ct:1\" }".to_owned();
    let unsorted_jcs =
        "{\"id\":\"did:ct:1\",\"@context\":\"https://www.w3.org/ns/cid/v1\"}".to_owned();
    let priv_jcs = "{\"@context\":\"https://www.w3.org/ns/cid/v1\",\"authentication\":[\"did:ct:anchor#auth-1\"],\"id\":\"did:ct:anchor\",\"keyAgreement\":[\"did:ct:anchor#ka-1\"],\"verificationMethod\":[{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#auth-1\",\"publicKeyJwk\":{\"alg\":\"ML-DSA-87\",\"kty\":\"AKP\",\"priv\":\"SECRET\",\"pub\":\"PUB\"},\"type\":\"JsonWebKey\"},{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#ka-1\",\"publicKeyMultibase\":\"zMlkem\",\"type\":\"ChainTorrentModuleLweEnvelopeKey2026\"}]}".to_owned();
    let mixed_jcs = "{\"@context\":\"https://www.w3.org/ns/cid/v1\",\"authentication\":[\"did:ct:anchor#auth-1\"],\"id\":\"did:ct:anchor\",\"keyAgreement\":[\"did:ct:anchor#ka-1\"],\"verificationMethod\":[{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#auth-1\",\"publicKeyJwk\":{\"alg\":\"ML-DSA-87\",\"kty\":\"AKP\",\"pub\":\"PUB\"},\"publicKeyMultibase\":\"zMixed\",\"type\":\"JsonWebKey\"},{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#ka-1\",\"publicKeyMultibase\":\"zMlkem\",\"type\":\"ChainTorrentModuleLweEnvelopeKey2026\"}]}".to_owned();

    let non_canonical_ws_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides {
                    jcs_canonical_utf8_json: Some(whitespace_jcs.clone()),
                    ..AkpDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });
    let non_canonical_order_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides {
                    jcs_canonical_utf8_json: Some(unsorted_jcs.clone()),
                    ..AkpDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });
    let priv_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides {
                    jcs_canonical_utf8_json: Some(priv_jcs),
                    ..AkpDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });
    let mixed_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides {
                    jcs_canonical_utf8_json: Some(mixed_jcs),
                    ..AkpDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });
    let missing_claims_params =
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument),
            view: Some(DidDocumentAnchorView::W3cCidMultikeyDocument(
                build_multikey_did_document_anchor_view(MultikeyDidDocumentAnchorViewOverrides {
                    jcs_canonical_utf8_json: Some("{}".to_owned()),
                    ..MultikeyDidDocumentAnchorViewOverrides::default()
                }),
            )),
        });

    // Act
    let on_chain_product = DidDocumentAnchor::try_new(
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
            view: Some(on_chain_valid),
        }),
    )
    .expect("valid on-chain did anchor");
    let akp_product = DidDocumentAnchor::try_new(build_did_document_anchor_constructor_params(
        DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: Some(akp_valid),
        },
    ))
    .expect("valid akp did anchor");
    let multikey_product = DidDocumentAnchor::try_new(
        build_did_document_anchor_constructor_params(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument),
            view: Some(multikey_valid),
        }),
    )
    .expect("valid multikey did anchor");

    // Assert
    assert_eq!(
        DidDocumentAnchor::try_new(mismatch_params),
        Err(KeyCommitmentError::DidDocumentAnchorFormMismatch {
            expected_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            actual_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        })
    );
    assert_eq!(
        DidDocumentAnchor::try_new(zero_digest_params),
        Err(KeyCommitmentError::ZeroDidDocumentAnchorDigest)
    );
    assert_eq!(
        DidDocumentAnchor::try_new(bad_scheme_params),
        Err(KeyCommitmentError::InvalidDidAuthenticationScheme {
            scheme_id: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        DidDocumentAnchor::try_new(encoding_mismatch_params),
        Err(KeyCommitmentError::DidVerificationMethodEncodingMismatch {
            expected_encoding: DidVerificationMethodEncoding::JsonWebKeyAkp,
            actual_encoding: DidVerificationMethodEncoding::Multikey,
        })
    );
    assert_eq!(
        DidDocumentAnchor::try_new(zero_thumbprint_params),
        Err(KeyCommitmentError::ZeroRfc9964AkpThumbprint)
    );
    assert_eq!(
        DidDocumentAnchor::try_new(bad_prefix_params),
        Err(KeyCommitmentError::InvalidMultikeyMulticodecPrefix {
            scheme_id: SignatureSchemeId::MlDsa87,
            expected_prefix: MULTICODEC_MLDSA87_PUB_CODE,
            actual_prefix: MULTICODEC_MLDSA65_PUB_CODE,
        })
    );
    assert_eq!(
        DidDocumentAnchor::try_new(bad_suite_params),
        Err(KeyCommitmentError::UnsupportedDidKeyAgreementSuite {
            actual_suite: DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024,
        })
    );
    assert_eq!(
        DidDocumentAnchor::try_new(non_canonical_ws_params),
        Err(KeyCommitmentError::NonCanonicalDidDocumentJcs {
            byte_length: whitespace_jcs.len(),
        })
    );
    assert_eq!(
        DidDocumentAnchor::try_new(non_canonical_order_params),
        Err(KeyCommitmentError::NonCanonicalDidDocumentJcs {
            byte_length: unsorted_jcs.len(),
        })
    );
    assert_eq!(
        DidDocumentAnchor::try_new(priv_params),
        Err(KeyCommitmentError::DidDocumentContainsPrivateKeyMaterial)
    );
    assert_eq!(
        DidDocumentAnchor::try_new(mixed_params),
        Err(KeyCommitmentError::DidVerificationMethodMixesRepresentations)
    );
    assert_eq!(
        DidDocumentAnchor::try_new(missing_claims_params),
        Err(KeyCommitmentError::DidDocumentMissingRequiredProfileClaims)
    );
    assert_eq!(
        on_chain_product.form_descriptor(),
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest
    );
    assert_eq!(
        on_chain_product.encoding.len(),
        ON_CHAIN_DID_DOCUMENT_ANCHOR_ENCODED_BYTES
    );
    assert_eq!(
        akp_product.form_descriptor(),
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile
    );
    assert_eq!(
        multikey_product.form_descriptor(),
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument
    );
} // did_document_anchor_try_new_enforces_w3c_cid_rfc9964_metadata_and_jcs_conformance
