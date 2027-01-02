//! Unit tests proving `CT-KEY-COMMIT-V1` preimage framing, commitment derivation across all 8
//! schemes and 12 canonical public-key widths, refusal branches, and seeded `proptest` properties.

use proptest::collection::vec;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::key_commit::checked_preimage_dimensions;
use super::{
    BYTES64_DIGEST_BYTES, COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
    COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES, CryptoPrimitivesError, Cshake256ParamsOverrides,
    Cshake256PayloadOverrides, DeriveKeyCommitmentOpPayloadOverrides,
    DeriveKeyCommitmentParamsOverrides, DeriveKeyCommitmentPayloadOverrides, Digest64,
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ED25519_PUBLIC_KEY_BYTES, EvaluateCryptoPrimitiveDepsOverrides,
    EvaluateCryptoPrimitiveParamsOverrides, EvaluateCryptoPrimitivePayload,
    EvaluateCryptoPrimitiveSuccessReturn, KEY_COMMITMENT_DOMAIN_TAG,
    KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES, KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES, KeyCommitment64,
    KeyCommitment64ConstructorParamsOverrides, KeyCommitmentSchemeId, ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_87_PUBLIC_KEY_BYTES, SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
    SECP256K1_RAW_PUBLIC_KEY_BYTES, SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    VerifyKeyCommitmentOpPayloadOverrides, build_cshake256_params, build_cshake256_payload,
    build_derive_key_commitment_op_payload, build_derive_key_commitment_params,
    build_derive_key_commitment_payload, build_evaluate_crypto_primitive_deps,
    build_evaluate_crypto_primitive_params, build_key_commitment64_constructor_params,
    build_verify_key_commitment_op_payload, evaluate_crypto_primitive,
};

/// Covers: S42, BRANCH-KEY-COMMITMENT-PREIMAGE-AND-DERIVE-REFUSED
/// Contract: KeyCommitment64::try_new refuses all-zero 64-byte commitments, checked_preimage_dimensions refuses usize::MAX overflow, KeyCommitmentSchemeId::frame_commitment_preimage and KeyCommitment64::derive refuse out-of-bounds and invalid interior EC widths, and verify_public_key refuses tampered public keys.
/// Arrange: [0_u8; 64] KeyCommitment64ConstructorParams, usize::MAX preimage dimension, out-of-bounds and interior EC public-key slices, and a tampered ML-DSA-87 public key.
/// Act: evaluate KeyCommitment64::try_new, checked_preimage_dimensions, frame_commitment_preimage, derive, and verify_public_key.
/// Assert: each invalid input returns AllZeroKeyCommitment, PreimageLengthOverflow, PublicKeyLengthOutOfBounds, InvalidEllipticCurvePublicKeyWidth, or KeyCommitmentMismatch.
#[test]
fn key_commitment_refuses_zero_commitment_invalid_widths_overflow_and_mismatched_keys() {
    // Arrange
    let zero_params =
        build_key_commitment64_constructor_params(KeyCommitment64ConstructorParamsOverrides {
            scheme_id: Some(KeyCommitmentSchemeId::MlDsa87),
            bytes: Some([0_u8; BYTES64_DIGEST_BYTES]),
        });
    let mldsa_pk = vec![0x51_u8; ML_DSA_87_PUBLIC_KEY_BYTES];
    let mut tampered_pk = mldsa_pk.clone();
    tampered_pk[0] ^= 0x80;

    // Act
    let zero_res = KeyCommitment64::try_new(zero_params);
    let overflow_res = checked_preimage_dimensions(usize::MAX);
    let short_mldsa = KeyCommitmentSchemeId::MlDsa87
        .frame_commitment_preimage(&mldsa_pk[..ML_DSA_87_PUBLIC_KEY_BYTES.saturating_sub(1)]);
    let interior_secp = KeyCommitmentSchemeId::Secp256k1.frame_commitment_preimage(&[0x02_u8; 34]);
    let interior_p256 = KeyCommitmentSchemeId::EcdsaP256.frame_commitment_preimage(&[0x04_u8; 64]);
    let interior_p384 = KeyCommitmentSchemeId::EcdsaP384.frame_commitment_preimage(&[0x04_u8; 96]);
    let valid_commit = KeyCommitment64::derive(
        build_derive_key_commitment_params(DeriveKeyCommitmentParamsOverrides {
            scheme_id: Some(KeyCommitmentSchemeId::MlDsa87),
        }),
        build_derive_key_commitment_payload(&mldsa_pk, DeriveKeyCommitmentPayloadOverrides),
    );

    // Assert
    assert_eq!(zero_res, Err(CryptoPrimitivesError::AllZeroKeyCommitment));
    assert_eq!(
        overflow_res,
        Err(CryptoPrimitivesError::PreimageLengthOverflow {
            public_key_bytes: usize::MAX,
        })
    );
    assert_eq!(
        short_mldsa,
        Err(CryptoPrimitivesError::PublicKeyLengthOutOfBounds {
            scheme_id: KeyCommitmentSchemeId::MlDsa87,
            min_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
            max_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
            actual_bytes: ML_DSA_87_PUBLIC_KEY_BYTES.saturating_sub(1),
        })
    );
    assert_eq!(
        interior_secp,
        Err(CryptoPrimitivesError::InvalidEllipticCurvePublicKeyWidth {
            scheme_id: KeyCommitmentSchemeId::Secp256k1,
            actual_bytes: 34,
        })
    );
    assert_eq!(
        interior_p256,
        Err(CryptoPrimitivesError::InvalidEllipticCurvePublicKeyWidth {
            scheme_id: KeyCommitmentSchemeId::EcdsaP256,
            actual_bytes: 64,
        })
    );
    assert_eq!(
        interior_p384,
        Err(CryptoPrimitivesError::InvalidEllipticCurvePublicKeyWidth {
            scheme_id: KeyCommitmentSchemeId::EcdsaP384,
            actual_bytes: 96,
        })
    );
    assert!(valid_commit.is_ok());
    if let Ok(commit) = valid_commit {
        let mismatch = commit.verify_public_key(build_derive_key_commitment_payload(
            &tampered_pk,
            DeriveKeyCommitmentPayloadOverrides,
        ));
        assert_eq!(
            mismatch,
            Err(CryptoPrimitivesError::KeyCommitmentMismatch {
                scheme_id: KeyCommitmentSchemeId::MlDsa87,
            })
        );
    }
} // key_commitment_refuses_zero_commitment_invalid_widths_overflow_and_mismatched_keys

/// Covers: CR-11, S42, BRANCH-KEY-COMMITMENT-DERIVE-AND-VERIFY-SUCCESS
/// Contract: KeyCommitment64::derive streams b"CT-KEY-COMMIT-V1" || u16be(scheme_id) || u32be(|pk|) || pk into cSHAKE256("", "CT-KEY-COMMIT-V1") matching explicit frame_commitment_preimage hashing across all 12 canonical public-key widths of the 8 schemes, and distinguishes cross-scheme collisions on equal-width keys.
/// Arrange: all 12 canonical (KeyCommitmentSchemeId, pk_len) pairs across the 8 closed schemes, plus identical 33-byte Secp256k1 and EcdsaP256 public-key bytes and seeded proptest Ed25519 keys.
/// Act: frame preimages, derive commitments directly and via evaluate_crypto_primitive, verify public keys, and run deterministic ChaCha proptest collision checks.
/// Assert: every derived commitment equals Digest64::cshake256("", "CT-KEY-COMMIT-V1", framed_preimage), verifies cleanly, differs across Secp256k1 vs EcdsaP256 on identical 33B bytes, and proptest confirms distinct Ed25519 keys yield distinct commitments.
#[test]
fn key_commitment_derives_and_verifies_exact_s42_commitments_across_all_canonical_widths() {
    // Arrange
    let deps = build_evaluate_crypto_primitive_deps(EvaluateCryptoPrimitiveDepsOverrides);
    let params = build_evaluate_crypto_primitive_params(EvaluateCryptoPrimitiveParamsOverrides);
    let canonical_widths = [
        (KeyCommitmentSchemeId::MlDsa87, ML_DSA_87_PUBLIC_KEY_BYTES),
        (KeyCommitmentSchemeId::MlDsa65, ML_DSA_65_PUBLIC_KEY_BYTES),
        (
            KeyCommitmentSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
        ),
        (
            KeyCommitmentSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
        ),
        (KeyCommitmentSchemeId::Ed25519, ED25519_PUBLIC_KEY_BYTES),
        (
            KeyCommitmentSchemeId::Secp256k1,
            SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
        ),
        (
            KeyCommitmentSchemeId::Secp256k1,
            SECP256K1_RAW_PUBLIC_KEY_BYTES,
        ),
        (
            KeyCommitmentSchemeId::Secp256k1,
            SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        ),
        (
            KeyCommitmentSchemeId::EcdsaP256,
            ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES,
        ),
        (
            KeyCommitmentSchemeId::EcdsaP256,
            ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        ),
        (
            KeyCommitmentSchemeId::EcdsaP384,
            ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
        ),
        (
            KeyCommitmentSchemeId::EcdsaP384,
            ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        ),
    ];

    // Act & Assert
    for (scheme_id, pk_len) in canonical_widths {
        let pk: Vec<u8> = (0..pk_len)
            .map(|idx| u8::try_from(idx.wrapping_mul(29).wrapping_add(3) & 0xFF).unwrap_or(1))
            .collect();
        let framed = scheme_id.frame_commitment_preimage(&pk);
        assert!(framed.is_ok());
        if let Ok(preimage) = framed {
            let expected_len = KEY_COMMITMENT_DOMAIN_TAG
                .len()
                .saturating_add(KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES)
                .saturating_add(KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES)
                .saturating_add(pk_len);
            assert_eq!(preimage.len(), expected_len);
            assert_eq!(&preimage[..16], KEY_COMMITMENT_DOMAIN_TAG);
            assert_eq!(&preimage[16..18], &scheme_id.wire_code().to_be_bytes());
            assert_eq!(
                &preimage[18..22],
                &u32::try_from(pk_len).unwrap_or(0).to_be_bytes()
            );
            assert_eq!(&preimage[22..], pk.as_slice());

            let reference_digest = Digest64::cshake256(
                build_cshake256_params(b"", KEY_COMMITMENT_DOMAIN_TAG, Cshake256ParamsOverrides),
                build_cshake256_payload(&preimage, Cshake256PayloadOverrides),
            );
            let derived = KeyCommitment64::derive(
                build_derive_key_commitment_params(DeriveKeyCommitmentParamsOverrides {
                    scheme_id: Some(scheme_id),
                }),
                build_derive_key_commitment_payload(&pk, DeriveKeyCommitmentPayloadOverrides),
            );
            assert!(derived.is_ok());
            if let (Ok(ref_d), Ok(commit)) = (reference_digest, derived) {
                assert_eq!(commit.scheme_id(), scheme_id);
                assert_eq!(commit.as_bytes(), ref_d.as_bytes());
                assert_eq!(commit.to_bytes(), ref_d.to_bytes());
                assert_eq!(commit.to_digest64(), ref_d);
                assert!(commit.ct_matches_bytes(ref_d.as_bytes()));
                assert_eq!(
                    evaluate_crypto_primitive(
                        &deps,
                        params,
                        EvaluateCryptoPrimitivePayload::DeriveCommitment(
                            build_derive_key_commitment_op_payload(
                                &pk,
                                DeriveKeyCommitmentOpPayloadOverrides {
                                    scheme_id: Some(scheme_id),
                                },
                            ),
                        ),
                    ),
                    Ok(EvaluateCryptoPrimitiveSuccessReturn::DerivedCommitment(
                        commit
                    ))
                );
                assert_eq!(
                    evaluate_crypto_primitive(
                        &deps,
                        params,
                        EvaluateCryptoPrimitivePayload::VerifyCommitment(
                            build_verify_key_commitment_op_payload(
                                &pk,
                                VerifyKeyCommitmentOpPayloadOverrides {
                                    expected_commitment: Some(commit),
                                },
                            ),
                        ),
                    ),
                    Ok(EvaluateCryptoPrimitiveSuccessReturn::VerifiedCommitment)
                );
            }
        }
    }

    let shared_33b = [0x03_u8; 33];
    let secp_commit = KeyCommitment64::derive(
        build_derive_key_commitment_params(DeriveKeyCommitmentParamsOverrides {
            scheme_id: Some(KeyCommitmentSchemeId::Secp256k1),
        }),
        build_derive_key_commitment_payload(&shared_33b, DeriveKeyCommitmentPayloadOverrides),
    );
    let p256_commit = KeyCommitment64::derive(
        build_derive_key_commitment_params(DeriveKeyCommitmentParamsOverrides {
            scheme_id: Some(KeyCommitmentSchemeId::EcdsaP256),
        }),
        build_derive_key_commitment_payload(&shared_33b, DeriveKeyCommitmentPayloadOverrides),
    );
    if let (Ok(c1), Ok(c2)) = (&secp_commit, &p256_commit) {
        assert_ne!(c1.as_bytes(), c2.as_bytes());
    } else {
        assert!(secp_commit.is_ok());
    }

    let mut runner = TestRunner::new_with_rng(
        Config::with_cases(32),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x42_u8; 32]),
    );
    let strategy = (
        vec(0_u8..=u8::MAX, ED25519_PUBLIC_KEY_BYTES),
        vec(0_u8..=u8::MAX, ED25519_PUBLIC_KEY_BYTES),
    );
    let prop_res = runner.run(&strategy, |(pk_a, pk_b)| {
        if pk_a != pk_b {
            let ca = KeyCommitment64::derive(
                build_derive_key_commitment_params(DeriveKeyCommitmentParamsOverrides {
                    scheme_id: Some(KeyCommitmentSchemeId::Ed25519),
                }),
                build_derive_key_commitment_payload(&pk_a, DeriveKeyCommitmentPayloadOverrides),
            );
            let cb = KeyCommitment64::derive(
                build_derive_key_commitment_params(DeriveKeyCommitmentParamsOverrides {
                    scheme_id: Some(KeyCommitmentSchemeId::Ed25519),
                }),
                build_derive_key_commitment_payload(&pk_b, DeriveKeyCommitmentPayloadOverrides),
            );
            if let (Ok(a), Ok(b)) = (ca, cb)
                && a.to_bytes() == b.to_bytes()
            {
                return Err(TestCaseError::fail(
                    "distinct Ed25519 keys collided under CT-KEY-COMMIT-V1",
                ));
            }
        }
        Ok(())
    });
    assert!(prop_res.is_ok());
} // key_commitment_derives_and_verifies_exact_s42_commitments_across_all_canonical_widths
