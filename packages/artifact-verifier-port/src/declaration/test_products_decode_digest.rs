//! Unit tests for product receipt decoders (`decode_receipt`), pre-decode `form_descriptor`, and `KMAC256` `keyed_digest` across all three products in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, ProductKeyedDigestParamsOverrides,
    build_product_keyed_digest_params,
};
use protocol_products::key_commitment::{KeyCommitmentDomain, KeyCommitmentError};

use super::mock_products::{
    ArtifactProvenanceBundleConstructorParamsOverrides,
    ArtifactProvenanceBundleReceiptParamsOverrides, ArtifactProvenanceBundleViewOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleReceiptParamsOverrides,
    SignedArtifactBundleViewOverrides, VerifiedArtifactAttestationConstructorParamsOverrides,
    VerifiedArtifactAttestationReceiptParamsOverrides, VerifiedArtifactAttestationViewOverrides,
    build_artifact_provenance_bundle, build_artifact_provenance_bundle_receipt_params,
    build_artifact_provenance_bundle_view, build_signed_artifact_bundle,
    build_signed_artifact_bundle_receipt_params, build_signed_artifact_bundle_view,
    build_verified_artifact_attestation, build_verified_artifact_attestation_receipt_params,
    build_verified_artifact_attestation_view,
};
use super::products::checked_transcript_dimensions;
use super::{
    ArtifactProvenanceBundle, ArtifactProvenanceFormDescriptor, ArtifactVerifierDeclarationError,
    ArtifactVerifierDomain, MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES,
    MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES, SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES,
    SignedArtifactBundle, SignedArtifactBundleFormDescriptor, SigningKeyLifecycleState,
    VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES, VerifiedArtifactAttestation,
    VerifiedArtifactAttestationFormDescriptor,
};

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR, BRANCH-RECEIPT-DECODE-FORM-MISMATCH, BRANCH-RECEIPT-DECODE-EMPTY-OR-OVERSIZED-FRAME, BRANCH-RECEIPT-DECODE-UNSUPPORTED-ENCODING-VERSION, BRANCH-RECEIPT-DECODE-TRUNCATED-OR-TRAILING-FRAME, BRANCH-RECEIPT-DECODE-INVALID-WIRE-CODE-OR-DOMAIN-INVARIANT, BRANCH-RECEIPT-DECODE-VALID
/// Contract: form_descriptor reads pre-decode descriptors and decode_receipt enforces form match, frame bounds, V1 version, exact length, wire codes, and domain invariants across all three products.
/// Arrange: valid instances and targeted corrupt encodings of SignedArtifactBundle, ArtifactProvenanceBundle, and VerifiedArtifactAttestation.
/// Act: inspect form_descriptor() and call decode_receipt across valid and malformed frames.
/// Assert: valid products round-trip identically and each malformed variant returns its exact typed ArtifactVerifierDeclarationError.
#[test]
fn product_receipt_decoders_enforce_all_wire_and_domain_invariants() {
    // Arrange
    let bundle_view =
        build_signed_artifact_bundle_view(SignedArtifactBundleViewOverrides::default());
    let prov_view =
        build_artifact_provenance_bundle_view(ArtifactProvenanceBundleViewOverrides::default());
    let att_view = build_verified_artifact_attestation_view(
        VerifiedArtifactAttestationViewOverrides::default(),
    );
    let bundle = build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
        view: Some(bundle_view.clone()),
        ..SignedArtifactBundleConstructorParamsOverrides::default()
    });
    let prov =
        build_artifact_provenance_bundle(ArtifactProvenanceBundleConstructorParamsOverrides {
            view: Some(prov_view.clone()),
            ..ArtifactProvenanceBundleConstructorParamsOverrides::default()
        });
    let att = build_verified_artifact_attestation(
        VerifiedArtifactAttestationConstructorParamsOverrides {
            view: Some(att_view),
            ..VerifiedArtifactAttestationConstructorParamsOverrides::default()
        },
    );
    let empty_bundle = SignedArtifactBundle {
        form_descriptor: bundle.form_descriptor(),
        encoding: Vec::new(),
    };
    let oversized_bundle = SignedArtifactBundle {
        form_descriptor: bundle.form_descriptor(),
        encoding: vec![1_u8; MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES + 1],
    };
    let oversized_prov = ArtifactProvenanceBundle {
        form_descriptor: prov.form_descriptor(),
        encoding: vec![1_u8; MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES + 1],
    };
    let trailing_att = VerifiedArtifactAttestation {
        form_descriptor: att.form_descriptor(),
        encoding: vec![1_u8; VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES + 2],
    };
    let mut bad_ver = bundle.clone();
    bad_ver.encoding[0] = 0_u8;
    let mut trunc_bundle = bundle.clone();
    trunc_bundle.encoding.truncate(10);
    let mut trail_prov = prov.clone();
    trail_prov.encoding.push(0xFF_u8);
    let mut trunc_att = att.clone();
    trunc_att.encoding.truncate(100);
    let mut bad_os = bundle.clone();
    bad_os.encoding[1] = 99_u8;
    let mut bad_scheme = bundle.clone();
    bad_scheme.encoding[97..99].copy_from_slice(&0x00FF_u16.to_be_bytes());
    let mut revoked_att = att.clone();
    revoked_att.encoding[164] = SigningKeyLifecycleState::Revoked.wire_code();

    // Act
    let bundle_form = bundle.form_descriptor();
    let prov_form = prov.form_descriptor();
    let att_form = att.form_descriptor();
    let bundle_valid = bundle.decode_receipt(build_signed_artifact_bundle_receipt_params(
        SignedArtifactBundleReceiptParamsOverrides {
            accepted_form: Some(bundle_form),
        },
    ));
    let prov_valid = prov.decode_receipt(build_artifact_provenance_bundle_receipt_params(
        ArtifactProvenanceBundleReceiptParamsOverrides {
            accepted_form: Some(prov_form),
        },
    ));
    let att_valid = att.decode_receipt(build_verified_artifact_attestation_receipt_params(
        VerifiedArtifactAttestationReceiptParamsOverrides {
            accepted_form: Some(att_form),
        },
    ));
    let bundle_mismatch = bundle.decode_receipt(build_signed_artifact_bundle_receipt_params(
        SignedArtifactBundleReceiptParamsOverrides {
            accepted_form: Some(SignedArtifactBundleFormDescriptor::AppleNotarizedTicket),
        },
    ));
    let prov_mismatch = prov.decode_receipt(build_artifact_provenance_bundle_receipt_params(
        ArtifactProvenanceBundleReceiptParamsOverrides {
            accepted_form: Some(ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt),
        },
    ));
    let att_mismatch = att.decode_receipt(build_verified_artifact_attestation_receipt_params(
        VerifiedArtifactAttestationReceiptParamsOverrides {
            accepted_form: Some(VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover),
        },
    ));
    let bundle_empty_res = empty_bundle.decode_receipt(
        build_signed_artifact_bundle_receipt_params(SignedArtifactBundleReceiptParamsOverrides {
            accepted_form: Some(bundle_form),
        }),
    );
    let bundle_over_res = oversized_bundle.decode_receipt(
        build_signed_artifact_bundle_receipt_params(SignedArtifactBundleReceiptParamsOverrides {
            accepted_form: Some(bundle_form),
        }),
    );
    let prov_over_res =
        oversized_prov.decode_receipt(build_artifact_provenance_bundle_receipt_params(
            ArtifactProvenanceBundleReceiptParamsOverrides {
                accepted_form: Some(prov_form),
            },
        ));
    let att_trail_res =
        trailing_att.decode_receipt(build_verified_artifact_attestation_receipt_params(
            VerifiedArtifactAttestationReceiptParamsOverrides {
                accepted_form: Some(att_form),
            },
        ));
    let bad_ver_res = bad_ver.decode_receipt(build_signed_artifact_bundle_receipt_params(
        SignedArtifactBundleReceiptParamsOverrides {
            accepted_form: Some(bundle_form),
        },
    ));
    let trunc_bundle_res = trunc_bundle.decode_receipt(
        build_signed_artifact_bundle_receipt_params(SignedArtifactBundleReceiptParamsOverrides {
            accepted_form: Some(bundle_form),
        }),
    );
    let trail_prov_res =
        trail_prov.decode_receipt(build_artifact_provenance_bundle_receipt_params(
            ArtifactProvenanceBundleReceiptParamsOverrides {
                accepted_form: Some(prov_form),
            },
        ));
    let trunc_att_res =
        trunc_att.decode_receipt(build_verified_artifact_attestation_receipt_params(
            VerifiedArtifactAttestationReceiptParamsOverrides {
                accepted_form: Some(att_form),
            },
        ));
    let bad_os_res = bad_os.decode_receipt(build_signed_artifact_bundle_receipt_params(
        SignedArtifactBundleReceiptParamsOverrides {
            accepted_form: Some(bundle_form),
        },
    ));
    let bad_scheme_res = bad_scheme.decode_receipt(build_signed_artifact_bundle_receipt_params(
        SignedArtifactBundleReceiptParamsOverrides {
            accepted_form: Some(bundle_form),
        },
    ));
    let revoked_att_res =
        revoked_att.decode_receipt(build_verified_artifact_attestation_receipt_params(
            VerifiedArtifactAttestationReceiptParamsOverrides {
                accepted_form: Some(att_form),
            },
        ));

    // Assert
    assert_eq!(
        bundle_form,
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle
    );
    assert_eq!(
        prov_form,
        ArtifactProvenanceFormDescriptor::TransparencyLogAttestation
    );
    assert_eq!(
        att_form,
        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation
    );
    assert_eq!(bundle_valid, Ok(bundle_view));
    assert_eq!(prov_valid, Ok(prov_view));
    assert_eq!(att_valid, Ok(att_view));
    assert_eq!(
        bundle_mismatch,
        Err(ArtifactVerifierDeclarationError::SignedBundleFormMismatch {
            expected_form: SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
            actual_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
        })
    );
    assert_eq!(
        prov_mismatch,
        Err(ArtifactVerifierDeclarationError::ProvenanceFormMismatch {
            expected_form: ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
            actual_form: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
        })
    );
    assert_eq!(
        att_mismatch,
        Err(
            ArtifactVerifierDeclarationError::VerifiedAttestationFormMismatch {
                expected_form: VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
                actual_form: VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
            }
        )
    );
    assert_eq!(
        bundle_empty_res,
        Err(ArtifactVerifierDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        bundle_over_res,
        Err(
            ArtifactVerifierDeclarationError::ProductEncodingExceedsMaximum {
                max_bytes: MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES,
                actual_bytes: MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES + 1,
            }
        )
    );
    assert_eq!(
        prov_over_res,
        Err(
            ArtifactVerifierDeclarationError::ProductEncodingExceedsMaximum {
                max_bytes: MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES,
                actual_bytes: MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES + 1,
            }
        )
    );
    assert_eq!(
        att_trail_res,
        Err(ArtifactVerifierDeclarationError::TrailingEncodingBytes {
            expected_bytes: VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES,
            actual_bytes: VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES + 2,
        })
    );
    assert_eq!(
        bad_ver_res,
        Err(ArtifactVerifierDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(
        trunc_bundle_res,
        Err(ArtifactVerifierDeclarationError::TruncatedEncodingFrame {
            expected_min_bytes: SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES,
            actual_bytes: 10,
        })
    );
    assert_eq!(
        trail_prov_res,
        Err(ArtifactVerifierDeclarationError::TrailingEncodingBytes {
            expected_bytes: prov.encoding.len(),
            actual_bytes: prov.encoding.len() + 1,
        })
    );
    assert_eq!(
        trunc_att_res,
        Err(ArtifactVerifierDeclarationError::TruncatedEncodingFrame {
            expected_min_bytes: VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES,
            actual_bytes: 100,
        })
    );
    assert_eq!(
        bad_os_res,
        Err(ArtifactVerifierDeclarationError::UnknownWireCode {
            domain: ArtifactVerifierDomain::TargetOs,
            wire_code: 99_u8,
        })
    );
    assert_eq!(
        bad_scheme_res,
        Err(ArtifactVerifierDeclarationError::KeyCommitment(
            KeyCommitmentError::UnknownU16WireCode {
                domain: KeyCommitmentDomain::SignatureScheme,
                wire_code: 0x00FF_u16,
            }
        ))
    );
    assert_eq!(
        revoked_att_res,
        Err(ArtifactVerifierDeclarationError::RevokedSignerInVerifiedAttestation)
    );
} // product_receipt_decoders_enforce_all_wire_and_domain_invariants

/// Covers: SI-04, S30, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW, BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-ERROR, BRANCH-PRODUCT-KEYED-DIGEST-VALID
/// Contract: keyed_digest refuses oversized context, overflowing transcript dimensions, and invalid digest keys, and emits deterministic domain-separated KMAC256 digests across all three products.
/// Arrange: valid SignedArtifactBundle, ArtifactProvenanceBundle, VerifiedArtifactAttestation, and a SecretWrapper.
/// Act: test oversized context, checked_transcript_dimensions overflow, empty/oversized digest key, and valid digests across distinct contexts and products.
/// Assert: every error path returns its exact typed error; valid digests are deterministic and domain-separated across products and contexts.
#[test]
fn product_keyed_digest_enforces_bounds_overflow_and_domain_separation() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let key = b"artifact-verifier-product-digest-key-01";
    let bundle =
        build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides::default());
    let prov = build_artifact_provenance_bundle(
        ArtifactProvenanceBundleConstructorParamsOverrides::default(),
    );
    let att = build_verified_artifact_attestation(
        VerifiedArtifactAttestationConstructorParamsOverrides::default(),
    );
    let oversized_ctx = vec![0x41_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let oversized_key = vec![0x42_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];

    // Act
    let over_ctx_err = bundle.keyed_digest(build_product_keyed_digest_params(
        &secret,
        key,
        &oversized_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let overflow_err = checked_transcript_dimensions(usize::MAX, 16);
    let empty_key_err = prov.keyed_digest(build_product_keyed_digest_params(
        &secret,
        &[],
        b"ctx",
        ProductKeyedDigestParamsOverrides,
    ));
    let over_key_err = att.keyed_digest(build_product_keyed_digest_params(
        &secret,
        &oversized_key,
        b"ctx",
        ProductKeyedDigestParamsOverrides,
    ));
    let d_bundle_a = bundle
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            key,
            b"ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("bundle digest a");
    let d_bundle_a_repeat = bundle
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            key,
            b"ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("bundle digest a repeat");
    let d_bundle_b = bundle
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            key,
            b"ctx-b",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("bundle digest b");
    let d_prov = prov
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            key,
            b"ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("provenance digest");
    let d_att = att
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            key,
            b"ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("attestation digest");

    // Assert
    assert_eq!(
        over_ctx_err,
        Err(
            ArtifactVerifierDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            }
        )
    );
    assert_eq!(
        overflow_err,
        Err(
            ArtifactVerifierDeclarationError::DigestTranscriptLengthOverflow {
                context_bytes: usize::MAX,
                encoding_bytes: 16,
            }
        )
    );
    assert_eq!(
        empty_key_err,
        Err(ArtifactVerifierDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        over_key_err,
        Err(ArtifactVerifierDeclarationError::SecretWrapper(
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(d_bundle_a, d_bundle_a_repeat);
    assert_ne!(d_bundle_a, d_bundle_b);
    assert_ne!(d_bundle_a, d_prov);
    assert_ne!(d_bundle_a, d_att);
    assert_ne!(d_prov, d_att);
} // product_keyed_digest_enforces_bounds_overflow_and_domain_separation
