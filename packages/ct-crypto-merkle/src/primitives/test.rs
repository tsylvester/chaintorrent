//! Unit tests proving closed-set ordering, `KeyCommitmentSchemeId` boundary admissions,
//! `Digest64` constant-time equality, and secret-free diagnostics and error `source` chains for
//! [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use ct_boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use ct_canonical_frame::field_frame::ByteLengthBounds;
use subtle::ConstantTimeEq;

use super::{
    BYTES64_DIGEST_BYTES, COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
    COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES, ConstantTimeComparePayloadOverrides,
    CryptoPrimitivesError, Cshake256ParamsOverrides, DeriveKeyCommitmentPayloadOverrides, Digest64,
    Digest64Overrides, ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, ED25519_PUBLIC_KEY_BYTES,
    EvaluateCryptoPrimitiveDepsOverrides, EvaluateCryptoPrimitiveFn,
    EvaluateCryptoPrimitiveParamsOverrides, EvaluateCryptoPrimitivePayload,
    EvaluateCryptoPrimitiveSuccessReturn, KeyCommitment64ConstructorParamsOverrides,
    KeyCommitmentSchemeId, Kmac256DualPrfKeyPayloadOverrides, Kmac256DualPrfOpPayloadOverrides,
    Kmac256InitParamsOverrides, Kmac256KeyPayloadOverrides, Kmac256KeySource,
    Kmac256PayloadOverrides, Kmac256SingleKeyPayloadOverrides, Kmac256State, KmacCustomizationMode,
    ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES, SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
    SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES, Sha512DigestPayloadOverrides,
    Sha512StateParamsOverrides, Shake256DigestPayloadOverrides, Shake256StateParamsOverrides,
    SpongeChunkPayloadOverrides, SpongeOutputTarget, build_constant_time_compare_payload,
    build_cshake256_xof, build_derive_key_commitment_payload, build_digest64,
    build_evaluate_crypto_primitive_deps, build_evaluate_crypto_primitive_params,
    build_key_commitment64, build_kmac256_dual_prf_key_payload, build_kmac256_dual_prf_op_payload,
    build_kmac256_init_params, build_kmac256_key_payload, build_kmac256_payload,
    build_kmac256_single_key_payload, build_sha512_digest_payload, build_sha512_state,
    build_shake256_digest_payload, build_shake256_xof, build_sponge_chunk_payload,
    evaluate_crypto_primitive, mock_evaluate_crypto_primitive,
};

/// Covers: S42, BRANCH-CLOSED-SET-SPELLING-CODE-AND-ORDER
/// Contract: KeyCommitmentSchemeId::ALL exposes all 8 closed schemes in strictly ascending Ord and u16 wire_code order with exact canonical spellings, capability flags, and ByteLengthBounds, and Digest64, KeyCommitment64, and SpongeOutputTarget order deterministically in BTreeSet.
/// Arrange: KeyCommitmentSchemeId::ALL, two distinct Digest64 values, two KeyCommitment64 values, and two SpongeOutputTarget variants.
/// Act: evaluate name, wire_code, is_post_quantum_or_hybrid, has_pq_rotation_authority, public_key_byte_bounds, and BTreeSet ordering.
/// Assert: all 8 spellings, wire codes 0x0001..=0x0008, PQ/rotation flags, public-key bounds, and ascending BTreeSet orders match exact protocol declarations.
#[test]
fn closed_set_spellings_wire_codes_bounds_and_total_ordering_match_contract() {
    // Arrange
    let schemes = KeyCommitmentSchemeId::ALL;
    let low_digest = build_digest64(Digest64Overrides {
        bytes: Some([0x11_u8; BYTES64_DIGEST_BYTES]),
    });
    let high_digest = build_digest64(Digest64Overrides {
        bytes: Some([0x22_u8; BYTES64_DIGEST_BYTES]),
    });
    let mldsa_commit = build_key_commitment64(KeyCommitment64ConstructorParamsOverrides {
        scheme_id: Some(KeyCommitmentSchemeId::MlDsa87),
        bytes: Some([0x33_u8; BYTES64_DIGEST_BYTES]),
    });
    let ed_commit = build_key_commitment64(KeyCommitment64ConstructorParamsOverrides {
        scheme_id: Some(KeyCommitmentSchemeId::Ed25519),
        bytes: Some([0x01_u8; BYTES64_DIGEST_BYTES]),
    });
    let target_pub = SpongeOutputTarget::PublicBytes {
        output_byte_length: 32,
    };
    let target_sec = SpongeOutputTarget::SecretWrapped {
        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        },
    };

    // Act
    let names = schemes.map(KeyCommitmentSchemeId::name);
    let codes = schemes.map(KeyCommitmentSchemeId::wire_code);
    let pq_flags = schemes.map(KeyCommitmentSchemeId::is_post_quantum_or_hybrid);
    let rot_flags = schemes.map(KeyCommitmentSchemeId::has_pq_rotation_authority);
    let bounds = schemes.map(KeyCommitmentSchemeId::public_key_byte_bounds);
    let reversed_set: Vec<KeyCommitmentSchemeId> = schemes
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_digests: Vec<Digest64> = BTreeSet::from([high_digest, low_digest, high_digest])
        .into_iter()
        .collect();
    let ordered_commits: Vec<_> = BTreeSet::from([ed_commit, mldsa_commit])
        .into_iter()
        .collect();
    let ordered_targets: Vec<_> = BTreeSet::from([target_sec, target_pub])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        names,
        [
            "ml_dsa_87",
            "ml_dsa_65",
            "composite_mldsa87_ecdsa_p384_sha512",
            "composite_mldsa65_ecdsa_p384_sha512",
            "ed25519",
            "secp256k1",
            "ecdsa_p256",
            "ecdsa_p384",
        ]
    );
    assert_eq!(codes, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        pq_flags,
        [true, true, true, true, false, false, false, false]
    );
    assert_eq!(
        rot_flags,
        [true, false, false, false, false, false, false, false]
    );
    assert_eq!(
        bounds,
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
    assert_eq!(reversed_set, schemes.to_vec());
    assert_eq!(ordered_digests, vec![low_digest, high_digest]);
    assert_eq!(ordered_commits, vec![mldsa_commit, ed_commit]);
    assert_eq!(ordered_targets, vec![target_pub, target_sec]);
} // closed_set_spellings_wire_codes_bounds_and_total_ordering_match_contract

/// Covers: S42, BRANCH-SCHEME-ADMIT-KNOWN-NAME-AND-WIRE-CODE, BRANCH-SCHEME-REFUSE-UNKNOWN-NAME-AND-WIRE-CODE
/// Contract: KeyCommitmentSchemeId::try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u16> admit all 8 canonical variants and refuse unrecognized names, 0_u16, and out-of-range u16 codes.
/// Arrange: all 8 KeyCommitmentSchemeId::ALL variants alongside unrecognized names ("rsa_2048", "") and invalid wire codes (0_u16, 9_u16, u16::MAX).
/// Act: evaluate try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u16> across valid and invalid inputs.
/// Assert: every canonical variant round-trips identically and every invalid input returns UnknownKeyCommitmentSchemeName or UnknownKeyCommitmentSchemeWireCode.
#[test]
fn scheme_boundary_admissions_accept_canonical_and_refuse_unknown_inputs() {
    // Arrange
    let invalid_names = ["rsa_2048", "", "ML_DSA_87"];
    let invalid_codes = [0_u16, 9_u16, u16::MAX];

    // Act & Assert
    for scheme in KeyCommitmentSchemeId::ALL {
        assert_eq!(
            KeyCommitmentSchemeId::try_from_name(scheme.name()),
            Ok(scheme)
        );
        assert_eq!(KeyCommitmentSchemeId::try_from(scheme.name()), Ok(scheme));
        assert_eq!(
            KeyCommitmentSchemeId::try_from_wire_code(scheme.wire_code()),
            Ok(scheme)
        );
        assert_eq!(
            KeyCommitmentSchemeId::try_from(scheme.wire_code()),
            Ok(scheme)
        );
    }
    for bad_name in invalid_names {
        let expected = Err(CryptoPrimitivesError::UnknownKeyCommitmentSchemeName {
            unrecognized_name: bad_name.to_owned(),
        });
        assert_eq!(KeyCommitmentSchemeId::try_from_name(bad_name), expected);
        assert_eq!(KeyCommitmentSchemeId::try_from(bad_name), expected);
    }
    for bad_code in invalid_codes {
        let expected = Err(CryptoPrimitivesError::UnknownKeyCommitmentSchemeWireCode {
            wire_code: bad_code,
        });
        assert_eq!(
            KeyCommitmentSchemeId::try_from_wire_code(bad_code),
            expected
        );
        assert_eq!(KeyCommitmentSchemeId::try_from(bad_code), expected);
    }
} // scheme_boundary_admissions_accept_canonical_and_refuse_unknown_inputs

/// Covers: CR-11, BRANCH-DIGEST64-CONSTANT-TIME-EQUALITY
/// Contract: Digest64::from_bytes, as_bytes, to_bytes, is_all_zero, ct_eq_bytes, ct_eq_slice, ConstantTimeEq, PartialEq, and CompareConstantTime compare 64-byte digests and variable slices in constant time without early length-equal short-circuiting.
/// Arrange: zero Digest64, non-zero Digest64, single-bit-flipped Digest64, and CompareConstantTime payloads of equal, differing-byte, and differing-length slices.
/// Act: evaluate Digest64 methods, ConstantTimeEq::ct_eq, PartialEq::eq, evaluate_crypto_primitive(CompareConstantTime), and mock_evaluate_crypto_primitive.
/// Assert: zero detection, byte equality, single-bit mismatch rejection, wrong-length rejection, and mock function conformity all hold.
#[test]
fn digest64_and_constant_time_compare_enforce_exact_byte_equality() {
    // Arrange
    let zero_digest = Digest64::from_bytes([0_u8; BYTES64_DIGEST_BYTES]);
    let base_bytes = [0x6B_u8; BYTES64_DIGEST_BYTES];
    let mut flipped_bytes = base_bytes;
    flipped_bytes[63] ^= 0x01;
    let base_digest = Digest64::from_bytes(base_bytes);
    let same_digest = Digest64::from_bytes(base_bytes);
    let flipped_digest = Digest64::from_bytes(flipped_bytes);
    let deps = build_evaluate_crypto_primitive_deps(EvaluateCryptoPrimitiveDepsOverrides);
    let params = build_evaluate_crypto_primitive_params(EvaluateCryptoPrimitiveParamsOverrides);
    let mock_fn: EvaluateCryptoPrimitiveFn = mock_evaluate_crypto_primitive;

    // Act
    let eq_same = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::CompareConstantTime(build_constant_time_compare_payload(
            &base_bytes,
            &base_bytes,
            ConstantTimeComparePayloadOverrides,
        )),
    );
    let eq_diff_byte = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::CompareConstantTime(build_constant_time_compare_payload(
            &base_bytes,
            &flipped_bytes,
            ConstantTimeComparePayloadOverrides,
        )),
    );
    let eq_diff_len = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::CompareConstantTime(build_constant_time_compare_payload(
            &base_bytes,
            &base_bytes[..63],
            ConstantTimeComparePayloadOverrides,
        )),
    );
    let mock_out = mock_fn(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::CompareConstantTime(build_constant_time_compare_payload(
            b"a",
            b"b",
            ConstantTimeComparePayloadOverrides,
        )),
    );

    // Assert
    assert!(zero_digest.is_all_zero());
    assert!(!base_digest.is_all_zero());
    assert_eq!(base_digest.as_bytes(), &base_bytes);
    assert_eq!(base_digest.to_bytes(), base_bytes);
    assert!(bool::from(base_digest.ct_eq(&same_digest)));
    assert!(!bool::from(base_digest.ct_eq(&flipped_digest)));
    assert_eq!(base_digest, same_digest);
    assert_ne!(base_digest, flipped_digest);
    assert!(base_digest.ct_eq_bytes(&base_bytes));
    assert!(!base_digest.ct_eq_bytes(&flipped_bytes));
    assert!(base_digest.ct_eq_slice(&base_bytes));
    assert!(!base_digest.ct_eq_slice(&flipped_bytes));
    assert!(!base_digest.ct_eq_slice(&base_bytes[..32]));
    assert_eq!(
        eq_same,
        Ok(EvaluateCryptoPrimitiveSuccessReturn::ComparedConstantTime(
            true
        ))
    );
    assert_eq!(
        eq_diff_byte,
        Ok(EvaluateCryptoPrimitiveSuccessReturn::ComparedConstantTime(
            false
        ))
    );
    assert_eq!(
        eq_diff_len,
        Ok(EvaluateCryptoPrimitiveSuccessReturn::ComparedConstantTime(
            false
        ))
    );
    assert_eq!(
        mock_out,
        Ok(EvaluateCryptoPrimitiveSuccessReturn::ComparedConstantTime(
            true
        ))
    );
} // digest64_and_constant_time_compare_enforce_exact_byte_equality

/// Covers: CR-05, CR-11, S42, BRANCH-PRIMITIVES-ERROR-AND-DIAGNOSTICS-SECRET-FREE
/// Contract: CryptoPrimitivesError Display and Error::source render secret-free diagnostics (delegating source() strictly on SecretWrapper) and Debug across streaming states, payloads, and outputs never leaks raw secret or input bytes.
/// Arrange: ASCII secret markers inside SecretWrapper, raw key slices, input payloads, streaming states, and every CryptoPrimitivesError variant.
/// Act: format Debug across states, payloads, and outputs, and evaluate Display and Error::source() across all 15 CryptoPrimitivesError variants.
/// Assert: zero formatted strings contain the ASCII secret markers, SecretWrapper error delegates Error::source() to Some(&SecretWrapperError), and all 14 local variants return source() == None.
#[test]
fn diagnostics_and_errors_remain_secret_free_and_preserve_error_source() {
    // Arrange
    let secret_marker = b"SUPER_SECRET_RAW_KEY_MARKER_32B!";
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(secret_marker.to_vec()),
    });
    let mut sha_state = build_sha512_state(Sha512StateParamsOverrides);
    sha_state.update(build_sponge_chunk_payload(
        secret_marker,
        SpongeChunkPayloadOverrides,
    ));
    let mut shake_state = build_shake256_xof(Shake256StateParamsOverrides);
    shake_state.update(build_sponge_chunk_payload(
        secret_marker,
        SpongeChunkPayloadOverrides,
    ));
    let mut cshake_state = build_cshake256_xof(b"", b"ct.diag.v1", Cshake256ParamsOverrides);
    cshake_state.update(build_sponge_chunk_payload(
        secret_marker,
        SpongeChunkPayloadOverrides,
    ));
    let init_params = build_kmac256_init_params(
        KmacCustomizationMode::DomainSeparated(b"ct.diag.v1"),
        Kmac256InitParamsOverrides,
    );
    let kmac_res = Kmac256State::try_new(
        init_params,
        build_kmac256_key_payload(
            Kmac256KeySource::RawKeySlice(secret_marker),
            Kmac256KeyPayloadOverrides,
        ),
    );
    assert!(kmac_res.is_ok());

    let debug_samples = [
        format!("{sha_state:?}"),
        format!("{shake_state:?}"),
        format!("{cshake_state:?}"),
        format!("{kmac_res:?}"),
        format!(
            "{:?}",
            build_sha512_digest_payload(secret_marker, Sha512DigestPayloadOverrides)
        ),
        format!(
            "{:?}",
            build_shake256_digest_payload(secret_marker, Shake256DigestPayloadOverrides)
        ),
        format!(
            "{:?}",
            build_derive_key_commitment_payload(secret_marker, DeriveKeyCommitmentPayloadOverrides)
        ),
        format!(
            "{:?}",
            build_kmac256_payload(
                Kmac256KeySource::RawKeySlice(secret_marker),
                secret_marker,
                Kmac256PayloadOverrides,
            )
        ),
        format!(
            "{:?}",
            EvaluateCryptoPrimitivePayload::Kmac256SingleKey(build_kmac256_single_key_payload(
                init_params,
                Kmac256KeySource::WrappedSecret(&secret),
                secret_marker,
                Kmac256SingleKeyPayloadOverrides::default(),
            ))
        ),
        format!(
            "{:?}",
            EvaluateCryptoPrimitivePayload::Kmac256DualPrf(build_kmac256_dual_prf_op_payload(
                init_params,
                build_kmac256_dual_prf_key_payload(
                    Kmac256KeySource::WrappedSecret(&secret),
                    Kmac256KeySource::RawKeySlice(secret_marker),
                    Kmac256DualPrfKeyPayloadOverrides,
                ),
                secret_marker,
                Kmac256DualPrfOpPayloadOverrides::default(),
            ))
        ),
        format!(
            "{:?}",
            EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput(secret.clone())
        ),
    ];

    let inner_sw_err = SecretWrapperError::ZeroDeclaredByteLength;
    let wrapped_err = CryptoPrimitivesError::SecretWrapper(inner_sw_err);
    let local_errors = [
        CryptoPrimitivesError::EmptyCshakeDomainSeparation,
        CryptoPrimitivesError::CshakeFunctionNameTooLong {
            actual_bytes: 300,
            max_bytes: 256,
        },
        CryptoPrimitivesError::CustomizationTooLong {
            actual_bytes: 300,
            max_bytes: 256,
        },
        CryptoPrimitivesError::EmptyKmacCustomization,
        CryptoPrimitivesError::KmacKeyLengthOutOfRange {
            min_bytes: 16,
            max_bytes: 1_024,
            actual_bytes: 8,
        },
        CryptoPrimitivesError::XofOutputLengthOutOfRange {
            min_bytes: 1,
            max_bytes: 262_144,
            actual_bytes: 0,
        },
        CryptoPrimitivesError::KmacOutputLengthOutOfRange {
            min_bytes: 16,
            max_bytes: 262_144,
            actual_bytes: 4,
        },
        CryptoPrimitivesError::UnknownKeyCommitmentSchemeName {
            unrecognized_name: "unknown".to_owned(),
        },
        CryptoPrimitivesError::UnknownKeyCommitmentSchemeWireCode { wire_code: 0 },
        CryptoPrimitivesError::PublicKeyLengthOutOfBounds {
            scheme_id: KeyCommitmentSchemeId::Ed25519,
            min_bytes: 32,
            max_bytes: 32,
            actual_bytes: 16,
        },
        CryptoPrimitivesError::InvalidEllipticCurvePublicKeyWidth {
            scheme_id: KeyCommitmentSchemeId::Secp256k1,
            actual_bytes: 40,
        },
        CryptoPrimitivesError::PreimageLengthOverflow {
            public_key_bytes: usize::MAX,
        },
        CryptoPrimitivesError::AllZeroKeyCommitment,
        CryptoPrimitivesError::KeyCommitmentMismatch {
            scheme_id: KeyCommitmentSchemeId::MlDsa87,
        },
    ];

    // Act & Assert
    for rendered in &debug_samples {
        assert!(!rendered.contains("SUPER_SECRET"));
    }
    assert!(!wrapped_err.to_string().is_empty());
    assert!(wrapped_err.source().is_some());
    for err in &local_errors {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
} // diagnostics_and_errors_remain_secret_free_and_preserve_error_source
