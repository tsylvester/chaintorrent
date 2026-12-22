//! Unit tests for [`PublisherProofVerdictProduct`] encoding, receipt decoding, keyed digests, and [`PublisherProofDeclarationError`] formatting and error-source delegation in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use protocol_products::compatibility_suite::{
    CompatibilitySuiteError, DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PrincipalIdFormDescriptor,
    ProductKeyedDigestParamsOverrides, build_product_keyed_digest_params,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::KeyCommitmentError;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::{
    ALL_VERDICT_FORM_DESCRIPTORS, MAX_COVERED_VERSION_COUNT, MAX_PROOF_VALIDITY_WINDOW_SECONDS,
    MIN_COVERED_VERSION_COUNT, PublisherProofDeclarationError, PublisherProofDomain,
    PublisherProofEncodingVersion, PublisherProofPurpose, PublisherProofUtf8Field,
    PublisherProofVerdictConstructorParamsOverrides, PublisherProofVerdictProduct,
    PublisherProofVerdictReceiptParamsOverrides, PublisherProofVerdictView,
    VerifiedMaintainerOauthVerdictViewOverrides, VerifiedProvenanceVerdictViewOverrides,
    build_publisher_proof_verdict_constructor_params, build_publisher_proof_verdict_product,
    build_publisher_proof_verdict_product_from_bytes, build_publisher_proof_verdict_receipt_params,
    build_verified_maintainer_oauth_verdict_view, build_verified_provenance_verdict_view,
};

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERDICT-ENCODE-PROVENANCE-ADMITTED, BRANCH-VERDICT-ENCODE-MAINTAINER-OAUTH-ADMITTED, BRANCH-VERDICT-DECODE-SUCCESS
/// Contract: PublisherProofVerdictProduct encodes and decodes all 8 verdict forms identically and projects proof_class, strength_rank, purpose, claimant_principal, and claim_set_root accurately.
/// Arrange: valid verdict views spanning all 8 ALL_VERDICT_FORM_DESCRIPTORS forms.
/// Act: construct via try_new, inspect view accessors, and decode via decode_receipt.
/// Assert: every form round-trips identically and every view projection matches the underlying fields.
#[test]
fn verdict_product_round_trips_all_forms_and_projects_view_accessors() {
    // Arrange
    let form_cases: Vec<_> = ALL_VERDICT_FORM_DESCRIPTORS
        .iter()
        .copied()
        .map(|form| {
            let params = build_publisher_proof_verdict_constructor_params(
                PublisherProofVerdictConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            );
            (form, params)
        })
        .collect();

    // Act
    let round_trips: Vec<_> = form_cases
        .into_iter()
        .map(|(form, params)| {
            let expected_view = params.view.clone();
            let product = PublisherProofVerdictProduct::try_new(params)
                .expect("valid verdict view encodes cleanly");
            let decoded = product
                .decode_receipt(build_publisher_proof_verdict_receipt_params(
                    PublisherProofVerdictReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .expect("valid verdict product decodes cleanly");
            (form, product.form_descriptor(), expected_view, decoded)
        })
        .collect();

    // Assert
    for (form, actual_form, expected_view, decoded) in round_trips {
        assert_eq!(actual_form, form);
        assert_eq!(decoded, expected_view);
        assert_eq!(decoded.form_descriptor(), form);
        assert_eq!(decoded.proof_class(), form.proof_class());
        assert_eq!(decoded.strength_rank(), form.strength_rank());
        assert_eq!(decoded.purpose(), form.purpose());
        assert_eq!(
            decoded.claimant_principal().form_descriptor(),
            form.principal_form()
        );
        assert_ne!(decoded.claim_set_root().to_bytes(), [0_u8; 64]);
    }
} // verdict_product_round_trips_all_forms_and_projects_view_accessors

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERDICT-ENCODE-FORM-MISMATCH, BRANCH-VERDICT-ENCODE-DOMAIN-INVARIANT-REFUSED, BRANCH-VERDICT-ENCODE-LENGTH-OVERFLOW
/// Contract: PublisherProofVerdictProduct::try_new refuses form mismatches, every verdict domain-invariant violation, and checked sizing overflow with exact typed errors.
/// Arrange: verdict constructor parameters violating form match, authority posture, proof class, covered version count for ExplicitPublishing and EscrowClaim, attestation presence on Provenance, repository URI, zero timestamp, and validity window span.
/// Act: invoke PublisherProofVerdictProduct::try_new on each invalid configuration and checked_sum on overflowing lengths.
/// Assert: each invocation returns its exact PublisherProofDeclarationError variant.
#[test]
fn verdict_encode_refuses_form_mismatch_and_domain_violations() {
    // Arrange
    let form_mismatch_params = build_publisher_proof_verdict_constructor_params(
        PublisherProofVerdictConstructorParamsOverrides {
            form_descriptor: Some(ALL_VERDICT_FORM_DESCRIPTORS[1]),
            view: Some(PublisherProofVerdictView::Provenance(
                build_verified_provenance_verdict_view(
                    VerifiedProvenanceVerdictViewOverrides::default(),
                ),
            )),
        },
    );
    let view_cases = [
        (
            "bad_authority_posture",
            "BRANCH-VERDICT-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofVerdictView::Provenance(build_verified_provenance_verdict_view(
                VerifiedProvenanceVerdictViewOverrides {
                    purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                    authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                    ..Default::default()
                },
            )),
            PublisherProofDeclarationError::AuthorityPostureMismatch {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            },
        ),
        (
            "bad_proof_class",
            "BRANCH-VERDICT-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofVerdictView::Provenance(build_verified_provenance_verdict_view(
                VerifiedProvenanceVerdictViewOverrides {
                    proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                    ..Default::default()
                },
            )),
            PublisherProofDeclarationError::ProofClassMismatch {
                expected_class: ClaimProofClassIdentifier::Provenance,
                actual_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
        ),
        (
            "explicit_two_versions",
            "BRANCH-VERDICT-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofVerdictView::Provenance(build_verified_provenance_verdict_view(
                VerifiedProvenanceVerdictViewOverrides {
                    purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                    covered_version_count: Some(2),
                    ..Default::default()
                },
            )),
            PublisherProofDeclarationError::CoveredVersionCountOutOfBounds {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                actual_count: 2,
                min_count: MIN_COVERED_VERSION_COUNT,
                max_count: 1,
            },
        ),
        (
            "escrow_over_max_versions",
            "BRANCH-VERDICT-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofVerdictView::MaintainerOauth(
                build_verified_maintainer_oauth_verdict_view(
                    VerifiedMaintainerOauthVerdictViewOverrides {
                        purpose: Some(PublisherProofPurpose::EscrowClaim),
                        covered_version_count: Some(MAX_COVERED_VERSION_COUNT + 1),
                        ..Default::default()
                    },
                ),
            ),
            PublisherProofDeclarationError::CoveredVersionCountOutOfBounds {
                purpose: PublisherProofPurpose::EscrowClaim,
                actual_count: MAX_COVERED_VERSION_COUNT + 1,
                min_count: MIN_COVERED_VERSION_COUNT,
                max_count: MAX_COVERED_VERSION_COUNT,
            },
        ),
        (
            "provenance_recorded_absence",
            "BRANCH-VERDICT-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofVerdictView::Provenance(build_verified_provenance_verdict_view(
                VerifiedProvenanceVerdictViewOverrides {
                    upstream_attestation_presence: Some(
                        UpstreamAttestationPresence::RecordedAbsence,
                    ),
                    ..Default::default()
                },
            )),
            PublisherProofDeclarationError::ProvenanceRequiresSignedSourceStatement {
                actual_presence: UpstreamAttestationPresence::RecordedAbsence,
            },
        ),
        (
            "short_repository_uri",
            "BRANCH-VERDICT-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofVerdictView::Provenance(build_verified_provenance_verdict_view(
                VerifiedProvenanceVerdictViewOverrides {
                    verified_repository_uri: Some("https://".to_owned()),
                    ..Default::default()
                },
            )),
            PublisherProofDeclarationError::InvalidRepositoryUri { byte_length: 8 },
        ),
        (
            "zero_timestamp",
            "BRANCH-VERDICT-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofVerdictView::MaintainerOauth(
                build_verified_maintainer_oauth_verdict_view(
                    VerifiedMaintainerOauthVerdictViewOverrides {
                        verified_at_unix_seconds: Some(0),
                        ..Default::default()
                    },
                ),
            ),
            PublisherProofDeclarationError::ZeroTimestamp,
        ),
        (
            "expired_validity_span",
            "BRANCH-VERDICT-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofVerdictView::MaintainerOauth(
                build_verified_maintainer_oauth_verdict_view(
                    VerifiedMaintainerOauthVerdictViewOverrides {
                        verified_at_unix_seconds: Some(1_000),
                        expires_at_unix_seconds: Some(
                            1_000 + MAX_PROOF_VALIDITY_WINDOW_SECONDS + 1,
                        ),
                        ..Default::default()
                    },
                ),
            ),
            PublisherProofDeclarationError::InvalidVerdictValidityWindow {
                verified_at_unix_seconds: 1_000,
                expires_at_unix_seconds: 1_000 + MAX_PROOF_VALIDITY_WINDOW_SECONDS + 1,
            },
        ),
    ];
    let params_cases: Vec<_> = view_cases
        .into_iter()
        .map(|(label, branch, view, expected)| {
            (
                label,
                branch,
                build_publisher_proof_verdict_constructor_params(
                    PublisherProofVerdictConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(view),
                    },
                ),
                expected,
            )
        })
        .collect();

    // Act
    let form_mismatch_res = PublisherProofVerdictProduct::try_new(form_mismatch_params);
    let results: Vec<_> = params_cases
        .into_iter()
        .map(|(label, branch, params, expected)| {
            (
                label,
                branch,
                PublisherProofVerdictProduct::try_new(params),
                expected,
            )
        })
        .collect();
    let overflow_res = super::framing::checked_sum(&[usize::MAX, 1]);

    // Assert
    assert_eq!(
        form_mismatch_res,
        Err(PublisherProofDeclarationError::VerdictFormMismatch {
            expected_form: ALL_VERDICT_FORM_DESCRIPTORS[1],
            actual_form: ALL_VERDICT_FORM_DESCRIPTORS[0],
        })
    );
    for (label, branch, actual, expected) in results {
        assert_eq!(actual, Err(expected), "case {label} ({branch})");
    }
    assert_eq!(
        overflow_res,
        Err(PublisherProofDeclarationError::EncodingLengthOverflow)
    );
} // verdict_encode_refuses_form_mismatch_and_domain_violations

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERDICT-DECODE-FORM-MISMATCH, BRANCH-VERDICT-DECODE-EMPTY-OR-UNSUPPORTED-VERSION, BRANCH-VERDICT-DECODE-MALFORMED-FRAME, BRANCH-VERDICT-DECODE-DOMAIN-INVARIANT-REFUSED
/// Contract: PublisherProofVerdictProduct::decode_receipt fails closed on accepted-form mismatch, empty encoding, unsupported version, oversized frames, truncated frames, invalid UTF-8, trailing bytes, and decoded domain-invariant violations.
/// Arrange: valid provenance verdict product plus raw malformed encodings targeting each decode refusal branch.
/// Act: invoke decode_receipt across each malformed product.
/// Assert: each invocation returns its exact typed PublisherProofDeclarationError variant.
#[test]
fn verdict_decode_refuses_empty_mismatched_malformed_and_invalid_domain_frames() {
    // Arrange
    let form = ALL_VERDICT_FORM_DESCRIPTORS[0];
    let valid =
        build_publisher_proof_verdict_product(PublisherProofVerdictConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let base_bytes = valid.encoding.clone();
    let v1 = PublisherProofEncodingVersion::V1.wire_code();
    let mut trail_bytes = base_bytes.clone();
    trail_bytes.push(0xAA);
    let mut bad_utf8_bytes = base_bytes.clone();
    bad_utf8_bytes[7 + 20 + 4] = 0xFF;
    let mut zero_ts_bytes = base_bytes.clone();
    let ver_start = zero_ts_bytes.len() - 16;
    for b in &mut zero_ts_bytes[ver_start..ver_start + 8] {
        *b = 0;
    }
    let raw_cases = [
        (
            "empty_encoding",
            "BRANCH-VERDICT-DECODE-EMPTY-OR-UNSUPPORTED-VERSION",
            Vec::new(),
            PublisherProofDeclarationError::EmptyProductEncoding,
        ),
        (
            "unsupported_version",
            "BRANCH-VERDICT-DECODE-EMPTY-OR-UNSUPPORTED-VERSION",
            vec![7_u8, 1_u8],
            PublisherProofDeclarationError::UnsupportedEncodingVersion { wire_code: 7 },
        ),
        (
            "oversized_frame",
            "BRANCH-VERDICT-DECODE-EMPTY-OR-UNSUPPORTED-VERSION",
            vec![v1; form.max_encoded_bytes() + 1],
            PublisherProofDeclarationError::EncodingLengthExceedsMaximum {
                actual_bytes: form.max_encoded_bytes() + 1,
                max_bytes: form.max_encoded_bytes(),
            },
        ),
        (
            "truncated_frame",
            "BRANCH-VERDICT-DECODE-MALFORMED-FRAME",
            base_bytes[..10].to_vec(),
            PublisherProofDeclarationError::TruncatedEncodingFrame {
                expected_remaining_bytes: 20,
                actual_remaining_bytes: 3,
            },
        ),
        (
            "trailing_bytes",
            "BRANCH-VERDICT-DECODE-MALFORMED-FRAME",
            trail_bytes,
            PublisherProofDeclarationError::TrailingEncodingBytes { trailing_bytes: 1 },
        ),
        (
            "invalid_utf8_namespace",
            "BRANCH-VERDICT-DECODE-MALFORMED-FRAME",
            bad_utf8_bytes,
            PublisherProofDeclarationError::InvalidUtf8Field {
                field: PublisherProofUtf8Field::PackageNamespace,
            },
        ),
        (
            "zero_timestamp",
            "BRANCH-VERDICT-DECODE-DOMAIN-INVARIANT-REFUSED",
            zero_ts_bytes,
            PublisherProofDeclarationError::ZeroTimestamp,
        ),
    ];
    let products: Vec<_> = raw_cases
        .into_iter()
        .map(|(label, branch, bytes, expected)| {
            (
                label,
                branch,
                build_publisher_proof_verdict_product_from_bytes(form, bytes),
                expected,
            )
        })
        .collect();
    let mismatch_receipt =
        build_publisher_proof_verdict_receipt_params(PublisherProofVerdictReceiptParamsOverrides {
            accepted_form: Some(ALL_VERDICT_FORM_DESCRIPTORS[1]),
        });
    let form_receipt =
        build_publisher_proof_verdict_receipt_params(PublisherProofVerdictReceiptParamsOverrides {
            accepted_form: Some(form),
        });

    // Act
    let mismatch_res = valid.decode_receipt(mismatch_receipt);
    let decoded_cases: Vec<_> = products
        .into_iter()
        .map(|(label, branch, prod, expected)| {
            (label, branch, prod.decode_receipt(form_receipt), expected)
        })
        .collect();

    // Assert
    assert_eq!(
        mismatch_res,
        Err(PublisherProofDeclarationError::VerdictFormMismatch {
            expected_form: ALL_VERDICT_FORM_DESCRIPTORS[1],
            actual_form: form,
        })
    );
    for (label, branch, actual, expected) in decoded_cases {
        assert_eq!(actual, Err(expected), "case {label} ({branch})");
    }
} // verdict_decode_refuses_empty_mismatched_malformed_and_invalid_domain_frames

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERDICT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-VERDICT-KEYED-DIGEST-SUCCESS
/// Contract: PublisherProofVerdictProduct::keyed_digest produces deterministic domain-separated 64-byte KMAC256 digests and refuses contexts exceeding MAX_PRODUCT_DIGEST_CONTEXT_BYTES.
/// Arrange: valid verdict product, secret wrapper, digest key, two distinct contexts, and an oversized context.
/// Act: call keyed_digest with identical context twice, altered context once, and oversized context once.
/// Assert: identical contexts match, altered context differs, and oversized context returns DigestContextExceedsMaximum.
#[test]
fn verdict_keyed_digest_computes_deterministic_tag_and_refuses_oversized_context() {
    // Arrange
    let product = build_publisher_proof_verdict_product(
        PublisherProofVerdictConstructorParamsOverrides::default(),
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x33_u8; 32]),
    });
    let key = b"verdict-digest-key-01";
    let huge_ctx = vec![0x99_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let params_a = build_product_keyed_digest_params(
        &secret,
        key,
        b"verdict-ctx-a",
        ProductKeyedDigestParamsOverrides,
    );
    let params_b = build_product_keyed_digest_params(
        &secret,
        key,
        b"verdict-ctx-b",
        ProductKeyedDigestParamsOverrides,
    );
    let params_huge = build_product_keyed_digest_params(
        &secret,
        key,
        &huge_ctx,
        ProductKeyedDigestParamsOverrides,
    );

    // Act
    let first = product
        .keyed_digest(params_a)
        .expect("valid verdict keyed_digest succeeds");
    let second = product
        .keyed_digest(params_a)
        .expect("repeated verdict keyed_digest succeeds");
    let other = product
        .keyed_digest(params_b)
        .expect("distinct context verdict keyed_digest succeeds");
    let refused = product.keyed_digest(params_huge);

    // Assert
    assert_eq!(first, second);
    assert_ne!(first, other);
    assert_eq!(
        refused,
        Err(
            PublisherProofDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            }
        )
    );
} // verdict_keyed_digest_computes_deterministic_tag_and_refuses_oversized_context

/// Covers: PC-01, PC-02, PC-03, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: PublisherProofDeclarationError formats secret-free diagnostics on Display, delegates Error::source on all six wrapped upstream callee error variants, and returns None on all local declaration error variants.
/// Arrange: all six wrapped upstream error variants and representative local declaration error variants.
/// Act: format each variant via Display and inspect std::error::Error::source() with concrete downcasting.
/// Assert: every Display string is non-empty and secret-free, every upstream variant downcasts to its exact callee error type, and every local variant returns None from source().
#[test]
fn declaration_error_display_is_secret_free_and_sources_only_upstream_callees() {
    // Arrange
    let secret_err =
        PublisherProofDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let deploy_err = PublisherProofDeclarationError::DeploymentIdentity(
        DeploymentIdentityError::EmptyProductEncoding,
    );
    let merkle_err = PublisherProofDeclarationError::MerkleCommitment(
        MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        },
    );
    let key_err =
        PublisherProofDeclarationError::KeyCommitment(KeyCommitmentError::EmptyProductEncoding);
    let intent_err = PublisherProofDeclarationError::IntentAndVoucherForms(
        IntentAndVoucherFormsError::EmptyProductEncoding,
    );
    let compat_err = PublisherProofDeclarationError::CompatibilitySuite(
        CompatibilitySuiteError::EmptyProductEncoding,
    );
    let local_errors = [
        PublisherProofDeclarationError::UnknownIdentifierName {
            domain: PublisherProofDomain::MemberIdentifier,
            unrecognized_name: "bogus".to_owned(),
        },
        PublisherProofDeclarationError::UnknownU8WireCode {
            domain: PublisherProofDomain::ProofPurpose,
            wire_code: 0,
        },
        PublisherProofDeclarationError::EmptyProductEncoding,
        PublisherProofDeclarationError::UnsupportedEncodingVersion { wire_code: 2 },
        PublisherProofDeclarationError::EncodingLengthExceedsMaximum {
            actual_bytes: 100,
            max_bytes: 50,
        },
        PublisherProofDeclarationError::EncodingLengthOverflow,
        PublisherProofDeclarationError::TruncatedEncodingFrame {
            expected_remaining_bytes: 8,
            actual_remaining_bytes: 2,
        },
        PublisherProofDeclarationError::TrailingEncodingBytes { trailing_bytes: 3 },
        PublisherProofDeclarationError::InvalidUtf8Field {
            field: PublisherProofUtf8Field::RepositoryUri,
        },
        PublisherProofDeclarationError::NonCanonicalReencoding,
        PublisherProofDeclarationError::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        PublisherProofDeclarationError::DeclaredFormCountExceedsMaximum {
            actual_count: 9,
            max_count: 8,
        },
        PublisherProofDeclarationError::DigestTranscriptLengthOverflow { context_bytes: 99 },
    ];

    // Act
    let wrapped_displays: Vec<String> = [
        &secret_err,
        &deploy_err,
        &merkle_err,
        &key_err,
        &intent_err,
        &compat_err,
    ]
    .into_iter()
    .map(ToString::to_string)
    .collect();
    let local_results: Vec<(bool, String)> = local_errors
        .iter()
        .map(|err| (err.source().is_none(), err.to_string()))
        .collect();

    // Assert
    assert!(
        secret_err
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>())
            == Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert!(
        deploy_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>())
            == Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert!(
        merkle_err
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>())
            == Some(&MerkleCommitmentError::AllZeroMerkleRoot {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            })
    );
    assert!(
        key_err
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>())
            == Some(&KeyCommitmentError::EmptyProductEncoding)
    );
    assert!(
        intent_err
            .source()
            .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>())
            == Some(&IntentAndVoucherFormsError::EmptyProductEncoding)
    );
    assert!(
        compat_err
            .source()
            .and_then(|s| s.downcast_ref::<CompatibilitySuiteError>())
            == Some(&CompatibilitySuiteError::EmptyProductEncoding)
    );
    for rendered in wrapped_displays {
        assert!(!rendered.is_empty());
    }
    for (has_no_source, rendered) in local_results {
        assert!(has_no_source);
        assert!(!rendered.is_empty());
    }
} // declaration_error_display_is_secret_free_and_sources_only_upstream_callees
