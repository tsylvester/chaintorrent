//! Unit tests for [`PublisherProofEvidenceProduct`] encoding, receipt decoding, keyed digests, constant-time equality, and form-descriptor-only rendering in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;
use subtle::ConstantTimeEq;

use super::{
    ALL_EVIDENCE_FORM_DESCRIPTORS, MAX_OAUTH_TOKEN_BYTES, MAX_PACKAGE_NAME_BYTES,
    MAX_PACKAGE_NAMESPACE_BYTES, MAX_REPOSITORY_URI_BYTES, MAX_SIGSTORE_BUNDLE_BYTES,
    MIN_OAUTH_TOKEN_BYTES, MIN_SIGSTORE_BUNDLE_BYTES, MaintainerOauthEvidenceViewOverrides,
    OAuthProviderScope, PublisherProofDeclarationError, PublisherProofDomain,
    PublisherProofEncodingVersion, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceKeyedDigestParamsOverrides, PublisherProofEvidenceProduct,
    PublisherProofEvidenceReceiptParamsOverrides, PublisherProofEvidenceView,
    PublisherProofUtf8Field, SigstoreProvenanceEvidenceViewOverrides,
    build_maintainer_oauth_evidence_view, build_publisher_proof_evidence_constructor_params,
    build_publisher_proof_evidence_keyed_digest_params, build_publisher_proof_evidence_product,
    build_publisher_proof_evidence_product_from_secret,
    build_publisher_proof_evidence_receipt_params, build_sigstore_provenance_evidence_view,
};

/// Covers: PC-01, PC-02, PC-03, BRANCH-EVIDENCE-ENCODE-PROVENANCE-ADMITTED, BRANCH-EVIDENCE-ENCODE-MAINTAINER-OAUTH-ADMITTED, BRANCH-EVIDENCE-DECODE-SUCCESS, BRANCH-EVIDENCE-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY
/// Contract: PublisherProofEvidenceProduct encodes and decodes all 8 evidence forms (both SigstoreProvenance and NpmMaintainerOauth) identically, enforces constant-time equality in test-support, and never emits secret bytes in Debug or Display.
/// Arrange: valid evidence views spanning all 8 ALL_EVIDENCE_FORM_DESCRIPTORS forms including sentinel secret OAuth token bytes.
/// Act: encode via try_new, decode via decode_receipt, compare via ConstantTimeEq/PartialEq, and format via Debug/Display.
/// Assert: every form round-trips identically, Debug/Display omit the sentinel token, and ConstantTimeEq distinguishes modified products.
#[test]
fn evidence_product_round_trips_all_forms_and_hides_secret_bytes() {
    // Arrange
    let sentinel = b"SENTINEL_OAUTH_SECRET_999".to_vec();
    let sentinel_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel.len(),
        }),
        secret_bytes: Some(sentinel),
    });
    let form_cases: Vec<_> = ALL_EVIDENCE_FORM_DESCRIPTORS
        .iter()
        .copied()
        .map(|form| {
            let params = build_publisher_proof_evidence_constructor_params(
                PublisherProofEvidenceConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            );
            (form, params)
        })
        .collect();
    let sentinel_view = PublisherProofEvidenceView::SigstoreProvenance(
        build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
            github_oauth_token: Some(sentinel_secret),
            ..Default::default()
        }),
    );
    let sentinel_form = sentinel_view.form_descriptor();
    let sentinel_params = build_publisher_proof_evidence_constructor_params(
        PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(sentinel_form),
            view: Some(sentinel_view),
        },
    );
    let product_b =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(sentinel_form),
            view: None,
        });

    // Act
    let round_trips: Vec<_> = form_cases
        .into_iter()
        .map(|(form, params)| {
            let expected_view = params.view.clone();
            let product = PublisherProofEvidenceProduct::try_new(params)
                .expect("valid evidence view encodes cleanly");
            let decoded = product
                .decode_receipt(build_publisher_proof_evidence_receipt_params(
                    PublisherProofEvidenceReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .expect("valid evidence product decodes cleanly");
            (form, product.form_descriptor(), expected_view, decoded)
        })
        .collect();
    let product_a = PublisherProofEvidenceProduct::try_new(sentinel_params)
        .expect("sentinel evidence encodes cleanly");
    let debug_text = format!("{product_a:?}");
    let display_text = format!("{product_a}");

    // Assert
    for (form, actual_form, expected_view, decoded) in round_trips {
        assert_eq!(actual_form, form);
        assert_eq!(decoded, expected_view);
    }
    assert!(!debug_text.contains("SENTINEL_OAUTH_SECRET"));
    assert!(!display_text.contains("SENTINEL_OAUTH_SECRET"));
    assert!(display_text.contains("sigstore_provenance"));
    assert_eq!(product_a.ct_eq(&product_a).unwrap_u8(), 1);
    assert_eq!(product_a.ct_eq(&product_b).unwrap_u8(), 0);
    assert_ne!(product_a, product_b);
} // evidence_product_round_trips_all_forms_and_hides_secret_bytes

/// Covers: PC-01, PC-02, PC-03, BRANCH-EVIDENCE-ENCODE-FORM-MISMATCH, BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED, BRANCH-EVIDENCE-ENCODE-LENGTH-OVERFLOW
/// Contract: PublisherProofEvidenceProduct::try_new refuses form mismatches, every domain-invariant violation (including over-maximum namespace, package name, and URI lengths), and checked sizing overflow with exact typed errors.
/// Arrange: evidence constructor parameters violating form match, namespace, package name, repository URI, attestation presence, Sigstore scheme, bundle bounds, OAuth scope, secret form, OAuth token length, and timestamp.
/// Act: call PublisherProofEvidenceProduct::try_new on each invalid input and checked_sum on overflowing lengths.
/// Assert: each call returns the exact PublisherProofDeclarationError variant specified for that invariant.
#[test]
fn evidence_encode_refuses_form_mismatch_and_every_domain_violation() {
    // Arrange
    let over_token_bytes = vec![0x22_u8; MAX_OAUTH_TOKEN_BYTES + 1];
    let form_mismatch_params = build_publisher_proof_evidence_constructor_params(
        PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[1]),
            view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(
                    SigstoreProvenanceEvidenceViewOverrides::default(),
                ),
            )),
        },
    );
    let view_cases = [
        (
            "bad_namespace_case",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    package_namespace: Some("BAD_UPPER".to_owned()),
                    ..Default::default()
                }),
            ),
            PublisherProofDeclarationError::InvalidPackageNamespace { byte_length: 9 },
        ),
        (
            "over_max_namespace",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    package_namespace: Some("a".repeat(MAX_PACKAGE_NAMESPACE_BYTES + 1)),
                    ..Default::default()
                }),
            ),
            PublisherProofDeclarationError::InvalidPackageNamespace {
                byte_length: MAX_PACKAGE_NAMESPACE_BYTES + 1,
            },
        ),
        (
            "bad_package_name_space",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    package_name: Some("has space".to_owned()),
                    ..Default::default()
                }),
            ),
            PublisherProofDeclarationError::InvalidPackageName { byte_length: 9 },
        ),
        (
            "over_max_package_name",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    package_name: Some("p".repeat(MAX_PACKAGE_NAME_BYTES + 1)),
                    ..Default::default()
                }),
            ),
            PublisherProofDeclarationError::InvalidPackageName {
                byte_length: MAX_PACKAGE_NAME_BYTES + 1,
            },
        ),
        (
            "insecure_repository_uri",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    repository_uri: Some("http://insecure.example/repo".to_owned()),
                    ..Default::default()
                }),
            ),
            PublisherProofDeclarationError::InvalidRepositoryUri { byte_length: 28 },
        ),
        (
            "over_max_repository_uri",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    repository_uri: Some(format!(
                        "https://{}",
                        "r".repeat(MAX_REPOSITORY_URI_BYTES - 7)
                    )),
                    ..Default::default()
                }),
            ),
            PublisherProofDeclarationError::InvalidRepositoryUri {
                byte_length: MAX_REPOSITORY_URI_BYTES + 1,
            },
        ),
        (
            "provenance_recorded_absence",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    upstream_attestation_presence: Some(
                        UpstreamAttestationPresence::RecordedAbsence,
                    ),
                    ..Default::default()
                }),
            ),
            PublisherProofDeclarationError::ProvenanceRequiresSignedSourceStatement {
                actual_presence: UpstreamAttestationPresence::RecordedAbsence,
            },
        ),
        (
            "unadmitted_sigstore_scheme",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    sigstore_signature_scheme: Some(SignatureSchemeId::Secp256k1),
                    ..Default::default()
                }),
            ),
            PublisherProofDeclarationError::UnadmittedSigstoreSignatureScheme {
                scheme_id: SignatureSchemeId::Secp256k1,
            },
        ),
        (
            "empty_sigstore_bundle",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    sigstore_bundle_bytes: Some(Vec::new()),
                    ..Default::default()
                }),
            ),
            PublisherProofDeclarationError::SigstoreBundleLengthOutOfBounds {
                actual_bytes: 0,
                min_bytes: MIN_SIGSTORE_BUNDLE_BYTES,
                max_bytes: MAX_SIGSTORE_BUNDLE_BYTES,
            },
        ),
        (
            "invalid_oauth_scope",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::MaintainerOauth(build_maintainer_oauth_evidence_view(
                MaintainerOauthEvidenceViewOverrides {
                    oauth_provider_scope: Some(OAuthProviderScope::GithubRepositoryControl),
                    ..Default::default()
                },
            )),
            PublisherProofDeclarationError::InvalidOAuthProviderScope {
                expected_scope: OAuthProviderScope::NpmMaintainerListing,
                actual_scope: OAuthProviderScope::GithubRepositoryControl,
            },
        ),
        (
            "wrong_oauth_secret_form",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::MaintainerOauth(build_maintainer_oauth_evidence_view(
                MaintainerOauthEvidenceViewOverrides {
                    maintainer_oauth_token: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(vec![0x11_u8; 16]),
                        },
                    )),
                    ..Default::default()
                },
            )),
            PublisherProofDeclarationError::InvalidOAuthTokenSecretForm {
                actual_form: SecretFormDescriptor::HolderSeed {
                    declared_byte_length: 16,
                },
            },
        ),
        (
            "over_max_oauth_token",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::MaintainerOauth(build_maintainer_oauth_evidence_view(
                MaintainerOauthEvidenceViewOverrides {
                    maintainer_oauth_token: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: over_token_bytes.len(),
                            }),
                            secret_bytes: Some(over_token_bytes),
                        },
                    )),
                    ..Default::default()
                },
            )),
            PublisherProofDeclarationError::OAuthTokenLengthOutOfBounds {
                actual_bytes: MAX_OAUTH_TOKEN_BYTES + 1,
                min_bytes: MIN_OAUTH_TOKEN_BYTES,
                max_bytes: MAX_OAUTH_TOKEN_BYTES,
            },
        ),
        (
            "zero_timestamp",
            "BRANCH-EVIDENCE-ENCODE-DOMAIN-INVARIANT-REFUSED",
            PublisherProofEvidenceView::MaintainerOauth(build_maintainer_oauth_evidence_view(
                MaintainerOauthEvidenceViewOverrides {
                    presented_at_unix_seconds: Some(0),
                    ..Default::default()
                },
            )),
            PublisherProofDeclarationError::ZeroTimestamp,
        ),
    ];
    let params_cases: Vec<_> = view_cases
        .into_iter()
        .map(|(label, branch, view, expected)| {
            (
                label,
                branch,
                build_publisher_proof_evidence_constructor_params(
                    PublisherProofEvidenceConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(view),
                    },
                ),
                expected,
            )
        })
        .collect();

    // Act
    let form_mismatch_res = PublisherProofEvidenceProduct::try_new(form_mismatch_params);
    let results: Vec<_> = params_cases
        .into_iter()
        .map(|(label, branch, params, expected)| {
            (
                label,
                branch,
                PublisherProofEvidenceProduct::try_new(params),
                expected,
            )
        })
        .collect();
    let overflow_res = super::framing::checked_sum(&[usize::MAX, 1]);

    // Assert
    assert_eq!(
        form_mismatch_res,
        Err(PublisherProofDeclarationError::EvidenceFormMismatch {
            expected_form: ALL_EVIDENCE_FORM_DESCRIPTORS[1],
            actual_form: ALL_EVIDENCE_FORM_DESCRIPTORS[0],
        })
    );
    for (label, branch, actual, expected) in results {
        assert_eq!(actual, Err(expected), "case {label} ({branch})");
    }
    assert_eq!(
        overflow_res,
        Err(PublisherProofDeclarationError::EncodingLengthOverflow)
    );
} // evidence_encode_refuses_form_mismatch_and_every_domain_violation

/// Covers: PC-01, PC-02, PC-03, BRANCH-EVIDENCE-DECODE-FORM-MISMATCH, BRANCH-EVIDENCE-DECODE-EMPTY-OR-UNSUPPORTED-VERSION, BRANCH-EVIDENCE-DECODE-MALFORMED-FRAME, BRANCH-EVIDENCE-DECODE-DOMAIN-INVARIANT-REFUSED
/// Contract: PublisherProofEvidenceProduct::decode_receipt fails closed on accepted-form mismatch, unsupported version, oversized frames, unknown header codes, truncated frames, invalid UTF-8, trailing bytes, and decoded domain-invariant violations.
/// Arrange: valid provenance product plus corrupted raw secret encodings targeting each decode refusal branch.
/// Act: invoke decode_receipt across each malformed product.
/// Assert: each invocation returns its exact typed PublisherProofDeclarationError variant.
#[test]
fn evidence_decode_refuses_mismatched_oversized_malformed_and_invalid_domain_frames() {
    // Arrange
    let form = ALL_EVIDENCE_FORM_DESCRIPTORS[0];
    let valid =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let base_bytes = valid.encoding.expose_secret_bytes().to_vec();
    let v1 = PublisherProofEncodingVersion::V1.wire_code();
    let mut trailing_bytes = base_bytes.clone();
    trailing_bytes.extend_from_slice(&[0xDE, 0xAD]);
    let mut bad_utf8_bytes = base_bytes.clone();
    bad_utf8_bytes[5 + 20 + 4] = 0xFF;
    let mut bad_purpose_bytes = base_bytes.clone();
    bad_purpose_bytes[2] = 0_u8;
    let mut zero_ts_bytes = base_bytes.clone();
    let ts_start = zero_ts_bytes.len() - 8;
    for b in &mut zero_ts_bytes[ts_start..] {
        *b = 0;
    }
    let raw_cases = [
        (
            "unsupported_version",
            "BRANCH-EVIDENCE-DECODE-EMPTY-OR-UNSUPPORTED-VERSION",
            vec![99_u8, 1_u8],
            PublisherProofDeclarationError::UnsupportedEncodingVersion { wire_code: 99 },
        ),
        (
            "oversized_frame",
            "BRANCH-EVIDENCE-DECODE-EMPTY-OR-UNSUPPORTED-VERSION",
            vec![v1; form.max_encoded_bytes() + 1],
            PublisherProofDeclarationError::EncodingLengthExceedsMaximum {
                actual_bytes: form.max_encoded_bytes() + 1,
                max_bytes: form.max_encoded_bytes(),
            },
        ),
        (
            "truncated_frame",
            "BRANCH-EVIDENCE-DECODE-MALFORMED-FRAME",
            base_bytes[..10].to_vec(),
            PublisherProofDeclarationError::TruncatedEncodingFrame {
                expected_remaining_bytes: 20,
                actual_remaining_bytes: 5,
            },
        ),
        (
            "trailing_bytes",
            "BRANCH-EVIDENCE-DECODE-MALFORMED-FRAME",
            trailing_bytes,
            PublisherProofDeclarationError::TrailingEncodingBytes { trailing_bytes: 2 },
        ),
        (
            "invalid_utf8_namespace",
            "BRANCH-EVIDENCE-DECODE-MALFORMED-FRAME",
            bad_utf8_bytes,
            PublisherProofDeclarationError::InvalidUtf8Field {
                field: PublisherProofUtf8Field::PackageNamespace,
            },
        ),
        (
            "unknown_purpose_wire_code",
            "BRANCH-EVIDENCE-DECODE-MALFORMED-FRAME",
            bad_purpose_bytes,
            PublisherProofDeclarationError::UnknownU8WireCode {
                domain: PublisherProofDomain::ProofPurpose,
                wire_code: 0,
            },
        ),
        (
            "zero_timestamp",
            "BRANCH-EVIDENCE-DECODE-DOMAIN-INVARIANT-REFUSED",
            zero_ts_bytes,
            PublisherProofDeclarationError::ZeroTimestamp,
        ),
    ];
    let products: Vec<_> = raw_cases
        .into_iter()
        .map(|(label, branch, bytes, expected)| {
            let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: bytes.len(),
                }),
                secret_bytes: Some(bytes),
            });
            (
                label,
                branch,
                build_publisher_proof_evidence_product_from_secret(form, secret),
                expected,
            )
        })
        .collect();
    let mismatch_receipt = build_publisher_proof_evidence_receipt_params(
        PublisherProofEvidenceReceiptParamsOverrides {
            accepted_form: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[1]),
        },
    );
    let form_receipt = build_publisher_proof_evidence_receipt_params(
        PublisherProofEvidenceReceiptParamsOverrides {
            accepted_form: Some(form),
        },
    );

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
        Err(PublisherProofDeclarationError::EvidenceFormMismatch {
            expected_form: ALL_EVIDENCE_FORM_DESCRIPTORS[1],
            actual_form: form,
        })
    );
    for (label, branch, actual, expected) in decoded_cases {
        assert_eq!(actual, Err(expected), "case {label} ({branch})");
    }
} // evidence_decode_refuses_mismatched_oversized_malformed_and_invalid_domain_frames

/// Covers: PC-01, PC-03, BRANCH-EVIDENCE-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-EVIDENCE-KEYED-DIGEST-SUCCESS
/// Contract: PublisherProofEvidenceProduct::keyed_digest produces deterministic domain-separated 64-byte KMAC256 digests within context bounds and refuses contexts exceeding MAX_PRODUCT_DIGEST_CONTEXT_BYTES.
/// Arrange: valid provenance evidence product, valid digest key, two distinct contexts, and an oversized context.
/// Act: invoke keyed_digest with identical context twice, altered context once, and oversized context once.
/// Assert: identical contexts match, altered context differs, and oversized context returns DigestContextExceedsMaximum.
#[test]
fn evidence_keyed_digest_computes_deterministic_tag_and_refuses_oversized_context() {
    // Arrange
    let product = build_publisher_proof_evidence_product(
        PublisherProofEvidenceConstructorParamsOverrides::default(),
    );
    let key = b"evidence-digest-key-01";
    let params_a = build_publisher_proof_evidence_keyed_digest_params(
        key,
        b"ctx-a",
        PublisherProofEvidenceKeyedDigestParamsOverrides,
    );
    let params_b = build_publisher_proof_evidence_keyed_digest_params(
        key,
        b"ctx-b",
        PublisherProofEvidenceKeyedDigestParamsOverrides,
    );
    let huge_ctx = vec![0x42_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let params_huge = build_publisher_proof_evidence_keyed_digest_params(
        key,
        &huge_ctx,
        PublisherProofEvidenceKeyedDigestParamsOverrides,
    );

    // Act
    let first = product
        .keyed_digest(params_a)
        .expect("valid evidence keyed_digest succeeds");
    let second = product
        .keyed_digest(params_a)
        .expect("repeated evidence keyed_digest succeeds");
    let other = product
        .keyed_digest(params_b)
        .expect("distinct context keyed_digest succeeds");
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
} // evidence_keyed_digest_computes_deterministic_tag_and_refuses_oversized_context
