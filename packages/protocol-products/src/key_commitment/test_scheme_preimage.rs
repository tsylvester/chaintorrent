//! Unit tests for `SignatureSchemeId` and `TlsKeyExchangeGroupIdentifier` capability classifications and `SignatureSchemeId::frame_commitment_preimage`.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::ByteLengthBounds;

use super::identifiers::checked_preimage_dimensions;
use super::{
    COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES, COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ED25519_PUBLIC_KEY_BYTES, KEY_COMMITMENT_DOMAIN_TAG, KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES,
    KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES, KeyCommitmentError, KeyCommitmentPreimageReturn,
    ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES, SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
    SECP256K1_RAW_PUBLIC_KEY_BYTES, SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES, SignatureSchemeId,
    TlsKeyExchangeGroupIdentifier,
};

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-11@v2, BRANCH-SCHEME-PQ-OR-HYBRID-CLASSIFICATION, BRANCH-SCHEME-HANDSHAKE-ADMISSION, BRANCH-SCHEME-PQ-ROTATION-AND-MIGRATION-AUTHORITY, BRANCH-SCHEME-RECOVERY-BOUNDS-AND-TLS-CATEGORY5
/// Contract: SignatureSchemeId classifies PQ/hybrid membership, handshake binding admission, exclusive ML-DSA-87 PQ rotation authority, exclusive Secp256k1 recovery support, and exact public_key_byte_bounds, while TlsKeyExchangeGroupIdentifier grants Category 5 primary capability solely to SecP384r1MlKem1024.
/// Arrange: SignatureSchemeId::ALL (8 variants) and TlsKeyExchangeGroupIdentifier::ALL (2 variants).
/// Act: evaluate is_post_quantum_or_hybrid, is_admitted_for_handshake_binding, has_pq_rotation_and_migration_authority, supports_public_key_recovery, public_key_byte_bounds, and is_category5_primary_capable.
/// Assert: booleans and ByteLengthBounds match exact protocol rules across every closed variant.
#[test]
fn signature_scheme_and_tls_group_capability_projections_match_protocol_matrix() {
    // Arrange
    let schemes = SignatureSchemeId::ALL;
    let tls_groups = TlsKeyExchangeGroupIdentifier::ALL;

    // Act
    let pq_or_hybrid = schemes.map(SignatureSchemeId::is_post_quantum_or_hybrid);
    let handshake_admitted = schemes.map(SignatureSchemeId::is_admitted_for_handshake_binding);
    let pq_authority = schemes.map(SignatureSchemeId::has_pq_rotation_and_migration_authority);
    let key_recovery = schemes.map(SignatureSchemeId::supports_public_key_recovery);
    let key_bounds = schemes.map(SignatureSchemeId::public_key_byte_bounds);
    let cat5_capable = tls_groups.map(TlsKeyExchangeGroupIdentifier::is_category5_primary_capable);

    // Assert
    assert_eq!(
        pq_or_hybrid,
        [true, true, true, true, false, false, false, false]
    );
    assert_eq!(
        handshake_admitted,
        [true, true, true, true, true, false, false, false]
    );
    assert_eq!(
        pq_authority,
        [true, false, false, false, false, false, false, false]
    );
    assert_eq!(
        key_recovery,
        [false, false, false, false, false, true, false, false]
    );
    assert_eq!(
        key_bounds,
        [
            ByteLengthBounds {
                min_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                max_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
            },
            ByteLengthBounds {
                min_bytes: ML_DSA_65_PUBLIC_KEY_BYTES,
                max_bytes: ML_DSA_65_PUBLIC_KEY_BYTES,
            },
            ByteLengthBounds {
                min_bytes: COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
                max_bytes: COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
            },
            ByteLengthBounds {
                min_bytes: COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
                max_bytes: COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
            },
            ByteLengthBounds {
                min_bytes: ED25519_PUBLIC_KEY_BYTES,
                max_bytes: ED25519_PUBLIC_KEY_BYTES,
            },
            ByteLengthBounds {
                min_bytes: SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
                max_bytes: SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
            },
            ByteLengthBounds {
                min_bytes: ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES,
                max_bytes: ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
            },
            ByteLengthBounds {
                min_bytes: ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
                max_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
            },
        ]
    );
    assert_eq!(cat5_capable, [true, false]);
} // signature_scheme_and_tls_group_capability_projections_match_protocol_matrix

struct PreimageRefusalCase {
    name: &'static str,
    scheme: SignatureSchemeId,
    pk_len: usize,
    expected: KeyCommitmentPreimageReturn,
}

struct PreimageValidCase {
    name: &'static str,
    scheme: SignatureSchemeId,
    pk_len: usize,
    fill: u8,
}

struct PreimageRefusalOutcome {
    name: &'static str,
    actual: KeyCommitmentPreimageReturn,
    expected: KeyCommitmentPreimageReturn,
}

struct PreimageValidOutcome {
    case: PreimageValidCase,
    pk: Vec<u8>,
    framed: Vec<u8>,
}

/// Covers: S42@v2, XA-01@v2, BRANCH-PREIMAGE-PUBLIC-KEY-LENGTH-OUT-OF-BOUNDS, BRANCH-PREIMAGE-INVALID-EC-PUBLIC-KEY-WIDTH, BRANCH-PREIMAGE-LENGTH-OVERFLOW, BRANCH-PREIMAGE-VALID@v2
/// Contract: SignatureSchemeId::frame_commitment_preimage refuses out-of-bounds public-key lengths, invalid interior elliptic-curve widths, and overflowing u32/usize preimage dimensions, and frames b"CT-KEY-COMMIT-V1" || u16be(scheme_id) || u32be(|pk|) || pk for every admitted canonical width across all eight schemes.
/// Arrange: out-of-bounds length cases, interior invalid EC widths (Secp256k1 34B/63B, EcdsaP256 64B, EcdsaP384 96B), overflowing usize::MAX preimage dimension, and all twelve valid canonical public-key widths across the eight SignatureSchemeId variants.
/// Act: invoke checked_preimage_dimensions on usize::MAX and frame_commitment_preimage on every refusal and valid case.
/// Assert: overflowing dimensions return PreimageFrameLengthOverflow, every refusal case matches exact PublicKeyLengthOutOfBounds or InvalidEllipticCurvePublicKeyWidth, and every valid case emits exact 16B domain tag + 2B big-endian wire_code + 4B big-endian length + raw public-key bytes.
#[test]
fn frame_commitment_preimage_enforces_exact_key_widths_and_frames_domain_separated_preimage() {
    // Arrange
    let mldsa87_under = ML_DSA_87_PUBLIC_KEY_BYTES.saturating_sub(1);
    let mldsa65_over = ML_DSA_65_PUBLIC_KEY_BYTES.saturating_add(1);
    let refusal_cases = [
        PreimageRefusalCase {
            name: "mldsa87_under_min",
            scheme: SignatureSchemeId::MlDsa87,
            pk_len: mldsa87_under,
            expected: Err(KeyCommitmentError::PublicKeyLengthOutOfBounds {
                scheme_id: SignatureSchemeId::MlDsa87,
                min_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                max_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                actual_bytes: mldsa87_under,
            }),
        },
        PreimageRefusalCase {
            name: "mldsa65_over_max",
            scheme: SignatureSchemeId::MlDsa65,
            pk_len: mldsa65_over,
            expected: Err(KeyCommitmentError::PublicKeyLengthOutOfBounds {
                scheme_id: SignatureSchemeId::MlDsa65,
                min_bytes: ML_DSA_65_PUBLIC_KEY_BYTES,
                max_bytes: ML_DSA_65_PUBLIC_KEY_BYTES,
                actual_bytes: mldsa65_over,
            }),
        },
        PreimageRefusalCase {
            name: "ed25519_empty",
            scheme: SignatureSchemeId::Ed25519,
            pk_len: 0,
            expected: Err(KeyCommitmentError::PublicKeyLengthOutOfBounds {
                scheme_id: SignatureSchemeId::Ed25519,
                min_bytes: ED25519_PUBLIC_KEY_BYTES,
                max_bytes: ED25519_PUBLIC_KEY_BYTES,
                actual_bytes: 0,
            }),
        },
        PreimageRefusalCase {
            name: "secp256k1_below_33",
            scheme: SignatureSchemeId::Secp256k1,
            pk_len: 32,
            expected: Err(KeyCommitmentError::PublicKeyLengthOutOfBounds {
                scheme_id: SignatureSchemeId::Secp256k1,
                min_bytes: SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
                max_bytes: SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
                actual_bytes: 32,
            }),
        },
        PreimageRefusalCase {
            name: "secp256k1_above_65",
            scheme: SignatureSchemeId::Secp256k1,
            pk_len: 66,
            expected: Err(KeyCommitmentError::PublicKeyLengthOutOfBounds {
                scheme_id: SignatureSchemeId::Secp256k1,
                min_bytes: SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
                max_bytes: SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
                actual_bytes: 66,
            }),
        },
        PreimageRefusalCase {
            name: "secp256k1_interior_34",
            scheme: SignatureSchemeId::Secp256k1,
            pk_len: 34,
            expected: Err(KeyCommitmentError::InvalidEllipticCurvePublicKeyWidth {
                scheme_id: SignatureSchemeId::Secp256k1,
                actual_bytes: 34,
            }),
        },
        PreimageRefusalCase {
            name: "secp256k1_interior_63",
            scheme: SignatureSchemeId::Secp256k1,
            pk_len: 63,
            expected: Err(KeyCommitmentError::InvalidEllipticCurvePublicKeyWidth {
                scheme_id: SignatureSchemeId::Secp256k1,
                actual_bytes: 63,
            }),
        },
        PreimageRefusalCase {
            name: "ecdsa_p256_interior_64",
            scheme: SignatureSchemeId::EcdsaP256,
            pk_len: 64,
            expected: Err(KeyCommitmentError::InvalidEllipticCurvePublicKeyWidth {
                scheme_id: SignatureSchemeId::EcdsaP256,
                actual_bytes: 64,
            }),
        },
        PreimageRefusalCase {
            name: "ecdsa_p384_interior_96",
            scheme: SignatureSchemeId::EcdsaP384,
            pk_len: 96,
            expected: Err(KeyCommitmentError::InvalidEllipticCurvePublicKeyWidth {
                scheme_id: SignatureSchemeId::EcdsaP384,
                actual_bytes: 96,
            }),
        },
    ];
    let valid_cases = [
        PreimageValidCase {
            name: "mldsa87",
            scheme: SignatureSchemeId::MlDsa87,
            pk_len: ML_DSA_87_PUBLIC_KEY_BYTES,
            fill: 0x11,
        },
        PreimageValidCase {
            name: "mldsa65",
            scheme: SignatureSchemeId::MlDsa65,
            pk_len: ML_DSA_65_PUBLIC_KEY_BYTES,
            fill: 0x22,
        },
        PreimageValidCase {
            name: "comp87",
            scheme: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            pk_len: COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
            fill: 0x33,
        },
        PreimageValidCase {
            name: "comp65",
            scheme: SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            pk_len: COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
            fill: 0x44,
        },
        PreimageValidCase {
            name: "ed25519",
            scheme: SignatureSchemeId::Ed25519,
            pk_len: ED25519_PUBLIC_KEY_BYTES,
            fill: 0x55,
        },
        PreimageValidCase {
            name: "secp256k1_33",
            scheme: SignatureSchemeId::Secp256k1,
            pk_len: SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
            fill: 0x66,
        },
        PreimageValidCase {
            name: "secp256k1_64",
            scheme: SignatureSchemeId::Secp256k1,
            pk_len: SECP256K1_RAW_PUBLIC_KEY_BYTES,
            fill: 0x67,
        },
        PreimageValidCase {
            name: "secp256k1_65",
            scheme: SignatureSchemeId::Secp256k1,
            pk_len: SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
            fill: 0x68,
        },
        PreimageValidCase {
            name: "p256_33",
            scheme: SignatureSchemeId::EcdsaP256,
            pk_len: ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES,
            fill: 0x77,
        },
        PreimageValidCase {
            name: "p256_65",
            scheme: SignatureSchemeId::EcdsaP256,
            pk_len: ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
            fill: 0x78,
        },
        PreimageValidCase {
            name: "p384_49",
            scheme: SignatureSchemeId::EcdsaP384,
            pk_len: ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
            fill: 0x88,
        },
        PreimageValidCase {
            name: "p384_97",
            scheme: SignatureSchemeId::EcdsaP384,
            pk_len: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
            fill: 0x89,
        },
    ];

    // Act
    let overflow_outcome = checked_preimage_dimensions(usize::MAX);
    let refusal_outcomes = refusal_cases.map(|case| {
        let pk = vec![0xAA_u8; case.pk_len];
        PreimageRefusalOutcome {
            name: case.name,
            actual: case.scheme.frame_commitment_preimage(&pk),
            expected: case.expected,
        }
    });
    let valid_outcomes = valid_cases.map(|case| {
        let pk = vec![case.fill; case.pk_len];
        let framed = case
            .scheme
            .frame_commitment_preimage(&pk)
            .expect("admitted width frames cleanly");
        PreimageValidOutcome { case, pk, framed }
    });

    // Assert
    assert_eq!(
        overflow_outcome,
        Err(KeyCommitmentError::PreimageFrameLengthOverflow {
            public_key_bytes: usize::MAX,
        })
    );
    for outcome in refusal_outcomes {
        assert_eq!(
            outcome.actual, outcome.expected,
            "refusal case failed: {}",
            outcome.name
        );
    }
    let header_len = KEY_COMMITMENT_DOMAIN_TAG
        .len()
        .saturating_add(KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES)
        .saturating_add(KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES);
    for outcome in valid_outcomes {
        let expected_len_u32 = u32::try_from(outcome.case.pk_len).expect("pk_len fits in u32");
        assert_eq!(
            outcome.framed.len(),
            header_len.saturating_add(outcome.case.pk_len),
            "valid case len: {}",
            outcome.case.name
        );
        assert_eq!(&outcome.framed[..16], KEY_COMMITMENT_DOMAIN_TAG);
        assert_eq!(
            &outcome.framed[16..18],
            &outcome.case.scheme.wire_code().to_be_bytes()
        );
        assert_eq!(&outcome.framed[18..22], &expected_len_u32.to_be_bytes());
        assert_eq!(&outcome.framed[22..], outcome.pk.as_slice());
    }
} // frame_commitment_preimage_enforces_exact_key_widths_and_frames_domain_separated_preimage
