//! Unit tests covering [`PublishedSourceKey`] and [`AttestationStatementPreimage`] for [`super`].

#![allow(clippy::expect_used)]

use package_host_port::declaration::{
    PackageHostDeclarationError, PackageIntegrityDigestConstructorParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_package_alias_key,
    build_package_integrity_digest,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentReceiptParamsOverrides, HandshakeKeyCommitmentView,
    KEY_COMMITMENT_DOMAIN_TAG, KeyCommitmentError, SignatureSchemeId,
    build_handshake_key_commitment_receipt_params,
};

use super::interface::{
    AttestationStatementPreimage, IngestAttestationSchemePolicy, IngestDeclarationError,
    IngestIdentifier, MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES, PublishedSourceKey,
};
use super::mock::{
    AttestationStatementConstructorParamsOverrides, AttestationStatementFromPartsParamsOverrides,
    PublishedSourceKeyConstructorParamsOverrides, build_attestation_statement_constructor_params,
    build_attestation_statement_from_parts_params, build_published_source_key,
    build_published_source_key_constructor_params,
};

/// Covers: LC08, PC-02, S30, BRANCH-SOURCE-KEY-DISALLOWED-SCHEME-OR-ZERO-REFUSED, BRANCH-SOURCE-KEY-KEY-COMMITMENT-OR-SEC1-REFUSED, BRANCH-SOURCE-KEY-TIMESTAMP-OR-REVOCATION-REFUSED, BRANCH-SOURCE-KEY-VALID-AND-ACTIVITY-WINDOW
/// Contract: PublishedSourceKey refuses disallowed schemes, all-zero key_id/public_key_bytes, non-SEC1 key widths, zero activation timestamps, and revocation before activation; valid keys project commitment_preimage, to_handshake_key_commitment, and [active_from, revoked_at) activity windows.
/// Arrange: invalid and valid PublishedSourceKeyConstructorParams spanning P-256/P-384 compressed and uncompressed SEC1 widths and activation/revocation boundaries.
/// Act: invoke PublishedSourceKey::try_new, commitment_preimage, to_handshake_key_commitment, and is_active_at.
/// Assert: exact refusal variants (carrying KeyCommitmentError unchanged) and exact activity window boundaries.
#[test]
fn published_source_key_enforces_sec1_scheme_timestamps_and_activity_window() {
    // Arrange
    let p256_uncompressed = vec![0x04_u8; ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    let p384_compressed = vec![0x02_u8; ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES];
    let p384_uncompressed = vec![0x04_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    let mut expected_preimage = KEY_COMMITMENT_DOMAIN_TAG.to_vec();
    expected_preimage.extend_from_slice(&SignatureSchemeId::EcdsaP256.wire_code().to_be_bytes());
    expected_preimage.extend_from_slice(&65_u32.to_be_bytes());
    expected_preimage.extend_from_slice(&p256_uncompressed);

    // Act
    let key = build_published_source_key(PublishedSourceKeyConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::EcdsaP256),
        public_key_bytes: Some(p256_uncompressed.clone()),
        active_from_unix_millis: Some(1_000),
        revoked_at_unix_millis: Some(Some(2_000)),
        ..PublishedSourceKeyConstructorParamsOverrides::default()
    });
    let preimage = key.commitment_preimage();
    let commitment = key
        .to_handshake_key_commitment()
        .expect("valid SourceKey produces HandshakeKeyCommitment");

    // Assert
    assert_eq!(
        PublishedSourceKey::try_new(build_published_source_key_constructor_params(
            PublishedSourceKeyConstructorParamsOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                ..PublishedSourceKeyConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::DisallowedAttestationScheme {
            policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            scheme_id: SignatureSchemeId::MlDsa87,
        })
    );
    assert_eq!(
        PublishedSourceKey::try_new(build_published_source_key_constructor_params(
            PublishedSourceKeyConstructorParamsOverrides {
                key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..PublishedSourceKeyConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::AllZeroSourceKeyId)
    );
    assert_eq!(
        PublishedSourceKey::try_new(build_published_source_key_constructor_params(
            PublishedSourceKeyConstructorParamsOverrides {
                public_key_bytes: Some(vec![0_u8; 33]),
                ..PublishedSourceKeyConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::AllZeroSourcePublicKey)
    );
    assert_eq!(
        PublishedSourceKey::try_new(build_published_source_key_constructor_params(
            PublishedSourceKeyConstructorParamsOverrides {
                public_key_bytes: Some(Vec::new()),
                ..PublishedSourceKeyConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::KeyCommitment(
            KeyCommitmentError::PublicKeyLengthOutOfBounds {
                scheme_id: SignatureSchemeId::EcdsaP256,
                min_bytes: 33,
                max_bytes: 65,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        PublishedSourceKey::try_new(build_published_source_key_constructor_params(
            PublishedSourceKeyConstructorParamsOverrides {
                scheme_id: Some(SignatureSchemeId::EcdsaP256),
                public_key_bytes: Some(vec![0x02_u8; 48]),
                ..PublishedSourceKeyConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::KeyCommitment(
            KeyCommitmentError::InvalidEllipticCurvePublicKeyWidth {
                scheme_id: SignatureSchemeId::EcdsaP256,
                actual_bytes: 48,
            }
        ))
    );
    assert_eq!(
        PublishedSourceKey::try_new(build_published_source_key_constructor_params(
            PublishedSourceKeyConstructorParamsOverrides {
                active_from_unix_millis: Some(0),
                ..PublishedSourceKeyConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::ZeroSourceKeyActivationTimestamp)
    );
    assert_eq!(
        PublishedSourceKey::try_new(build_published_source_key_constructor_params(
            PublishedSourceKeyConstructorParamsOverrides {
                active_from_unix_millis: Some(2_000),
                revoked_at_unix_millis: Some(Some(1_999)),
                ..PublishedSourceKeyConstructorParamsOverrides::default()
            }
        )),
        Err(IngestDeclarationError::RevocationPrecedesActivation {
            active_from_unix_millis: 2_000,
            revoked_at_unix_millis: 1_999,
        })
    );

    assert_eq!(key.source_id(), IngestIdentifier::Npm);
    assert_eq!(key.scheme_id(), SignatureSchemeId::EcdsaP256);
    assert_eq!(key.public_key_bytes(), p256_uncompressed.as_slice());
    assert_eq!(key.active_from_unix_millis(), 1_000);
    assert_eq!(key.revoked_at_unix_millis(), Some(2_000));
    assert!(!key.is_active_at(999));
    assert!(key.is_active_at(1_000));
    assert!(key.is_active_at(1_999));
    assert!(!key.is_active_at(2_000));
    assert_eq!(preimage, Ok(expected_preimage));
    assert_eq!(
        commitment.decode_receipt(build_handshake_key_commitment_receipt_params(
            HandshakeKeyCommitmentReceiptParamsOverrides {
                accepted_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            },
        )),
        Ok(HandshakeKeyCommitmentView {
            scheme_id: SignatureSchemeId::EcdsaP256,
            commitment: *key.key_id(),
        })
    );

    let p384_c = build_published_source_key(PublishedSourceKeyConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::EcdsaP384),
        public_key_bytes: Some(p384_compressed),
        revoked_at_unix_millis: Some(None),
        ..PublishedSourceKeyConstructorParamsOverrides::default()
    });
    assert!(p384_c.is_active_at(u64::MAX));
    let p384_u = build_published_source_key(PublishedSourceKeyConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::EcdsaP384),
        public_key_bytes: Some(p384_uncompressed),
        ..PublishedSourceKeyConstructorParamsOverrides::default()
    });
    assert_eq!(p384_u.scheme_id(), SignatureSchemeId::EcdsaP384);
} // published_source_key_enforces_sec1_scheme_timestamps_and_activity_window

/// Covers: FF-01, LC08, BRANCH-STATEMENT-PREIMAGE-INVALID, BRANCH-STATEMENT-PREIMAGE-VALID-AND-INFALLIBLE
/// Contract: AttestationStatementPreimage::from_alias_and_integrity constructs canonical "<alias>:<sri>" infallibly, while try_new refuses empty, over-ceiling, delimiter-malformed, invalid alias/SRI, and non-canonical statements.
/// Arrange: validated alias_key and integrity digest, plus empty, over-640-byte, missing-colon, double-colon, bad-alias, and bad-SRI strings.
/// Act: invoke from_alias_and_integrity and try_new across all cases.
/// Assert: infallible round-trip equals try_new output and all malformed strings yield exact refusal variants.
#[test]
fn attestation_statement_preimage_validates_canonical_format_and_roundtrips() {
    // Arrange
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let covered_integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default());
    let oversized = "a".repeat(MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES + 1);

    // Act
    let built = AttestationStatementPreimage::from_alias_and_integrity(
        build_attestation_statement_from_parts_params(
            AttestationStatementFromPartsParamsOverrides {
                alias_key: Some(alias_key.clone()),
                covered_integrity: Some(covered_integrity),
            },
        ),
    );
    let parsed =
        AttestationStatementPreimage::try_new(build_attestation_statement_constructor_params(
            AttestationStatementConstructorParamsOverrides {
                statement: Some(built.as_str().to_owned()),
            },
        ));

    // Assert
    assert_eq!(parsed, Ok(built.clone()));
    assert_eq!(built.alias_key(), &alias_key);
    assert_eq!(built.covered_integrity(), covered_integrity);
    assert_eq!(built.as_bytes(), built.as_str().as_bytes());
    assert_eq!(
        AttestationStatementPreimage::try_new(build_attestation_statement_constructor_params(
            AttestationStatementConstructorParamsOverrides {
                statement: Some(String::new()),
            },
        )),
        Err(IngestDeclarationError::InvalidAttestationStatementPreimage { byte_length: 0 })
    );
    assert_eq!(
        AttestationStatementPreimage::try_new(build_attestation_statement_constructor_params(
            AttestationStatementConstructorParamsOverrides {
                statement: Some(oversized.clone()),
            },
        )),
        Err(
            IngestDeclarationError::InvalidAttestationStatementPreimage {
                byte_length: oversized.len(),
            }
        )
    );
    assert_eq!(
        AttestationStatementPreimage::try_new(build_attestation_statement_constructor_params(
            AttestationStatementConstructorParamsOverrides {
                statement: Some("lodash@1.0.0-no-colon".to_owned()),
            },
        )),
        Err(IngestDeclarationError::InvalidAttestationStatementPreimage { byte_length: 21 })
    );
    assert_eq!(
        AttestationStatementPreimage::try_new(build_attestation_statement_constructor_params(
            AttestationStatementConstructorParamsOverrides {
                statement: Some(format!("{}:extra", built.as_str())),
            },
        )),
        Err(
            IngestDeclarationError::InvalidAttestationStatementPreimage {
                byte_length: built.as_str().len() + 6,
            }
        )
    );
    assert_eq!(
        AttestationStatementPreimage::try_new(build_attestation_statement_constructor_params(
            AttestationStatementConstructorParamsOverrides {
                statement: Some(format!("bad-alias:{}", covered_integrity.to_sri_string())),
            },
        )),
        Err(IngestDeclarationError::PackageHostDeclaration(
            PackageHostDeclarationError::InvalidPackageAliasSpecifier { byte_length: 9 }
        ))
    );
    assert_eq!(
        AttestationStatementPreimage::try_new(build_attestation_statement_constructor_params(
            AttestationStatementConstructorParamsOverrides {
                statement: Some(format!("{}:sha256-bad", alias_key.opaque_key_string())),
            },
        )),
        Err(IngestDeclarationError::PackageHostDeclaration(
            PackageHostDeclarationError::InvalidSriIntegrity { byte_length: 10 }
        ))
    );
} // attestation_statement_preimage_validates_canonical_format_and_roundtrips
