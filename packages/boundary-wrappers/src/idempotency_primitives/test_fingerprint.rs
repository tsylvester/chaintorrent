//! Unit tests proving [`InputFingerprint`] construction, secret-wrapper delegation, composite KMAC256 derivation, and match verification branches of [`super`].

#![allow(clippy::expect_used)]

use crate::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_keyed_digest, build_secret_wrapper,
};

use super::interface::{
    IdempotencyPrimitiveError, InputFingerprint, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
    MAX_FINGERPRINT_SECRET_DIGEST_COUNT,
};
use super::mock::{
    CompositeInputFingerprintParamsOverrides, InputFingerprintConstructorParamsOverrides,
    SecretInputFingerprintParamsOverrides, build_composite_input_fingerprint_params,
    build_input_fingerprint, build_input_fingerprint_constructor_params,
    build_secret_input_fingerprint_params,
};

/// Covers: XA-03, BRANCH-FINGERPRINT-TRY-NEW-ZERO-DIGEST
/// Contract: InputFingerprint::try_new refuses an all-zero 64-byte KeyedDigest with ZeroInputFingerprintDigest.
/// Arrange: InputFingerprintConstructorParams built with an all-zero KeyedDigest.
/// Act: call InputFingerprint::try_new.
/// Assert: returns Err(IdempotencyPrimitiveError::ZeroInputFingerprintDigest).
#[test]
fn input_fingerprint_try_new_refuses_all_zero_digest() {
    // Arrange
    let zero_digest = build_keyed_digest(KeyedDigestOverrides {
        bytes: Some([0_u8; KEYED_DIGEST_BYTE_LENGTH]),
    });
    let params =
        build_input_fingerprint_constructor_params(InputFingerprintConstructorParamsOverrides {
            digest: Some(zero_digest),
        });

    // Act
    let outcome = InputFingerprint::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(IdempotencyPrimitiveError::ZeroInputFingerprintDigest)
    );
} // input_fingerprint_try_new_refuses_all_zero_digest

/// Covers: XA-03, BRANCH-FINGERPRINT-TRY-NEW-VALID, BRANCH-FINGERPRINT-INSPECT-KEYED-DIGEST, BRANCH-FINGERPRINT-AS-BYTES
/// Contract: InputFingerprint::try_new wraps a non-zero KeyedDigest and exposes it via keyed_digest() and as_bytes().
/// Arrange: InputFingerprintConstructorParams built with 64 bytes filled with 0x4D_u8.
/// Act: construct InputFingerprint via try_new and inspect keyed_digest() and as_bytes().
/// Assert: keyed_digest().bytes and as_bytes() both equal [0x4D_u8; 64].
#[test]
fn input_fingerprint_try_new_admits_nonzero_digest_and_exposes_views() {
    // Arrange
    let digest = build_keyed_digest(KeyedDigestOverrides {
        bytes: Some([0x4D_u8; KEYED_DIGEST_BYTE_LENGTH]),
    });
    let params =
        build_input_fingerprint_constructor_params(InputFingerprintConstructorParamsOverrides {
            digest: Some(digest),
        });

    // Act
    let fingerprint =
        InputFingerprint::try_new(params).expect("non-zero 64-byte KeyedDigest is admitted");

    // Assert
    assert_eq!(
        fingerprint.keyed_digest().bytes,
        [0x4D_u8; KEYED_DIGEST_BYTE_LENGTH]
    );
    assert_eq!(fingerprint.as_bytes(), &[0x4D_u8; KEYED_DIGEST_BYTE_LENGTH]);
} // input_fingerprint_try_new_admits_nonzero_digest_and_exposes_views

/// Covers: XA-03, BRANCH-FINGERPRINT-FROM-SECRET-DIGEST-ERROR
/// Contract: InputFingerprint::from_secret_wrapper propagates SecretWrapper::keyed_digest validation errors unchanged inside IdempotencyPrimitiveError::SecretWrapper.
/// Arrange: valid SecretWrapper and SecretInputFingerprintParams built with empty digest_key.
/// Act: invoke InputFingerprint::from_secret_wrapper.
/// Assert: returns Err(IdempotencyPrimitiveError::SecretWrapper(SecretWrapperError::EmptyDigestKey)).
#[test]
fn input_fingerprint_from_secret_wrapper_propagates_secret_wrapper_digest_errors() {
    // Arrange
    let secret = build_secret_wrapper(Default::default());
    let params = build_secret_input_fingerprint_params(
        &secret,
        SecretInputFingerprintParamsOverrides {
            digest_key: Some(b""),
            ..Default::default()
        },
    );

    // Act
    let outcome = InputFingerprint::from_secret_wrapper(params);

    // Assert
    assert_eq!(
        outcome,
        Err(IdempotencyPrimitiveError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
} // input_fingerprint_from_secret_wrapper_propagates_secret_wrapper_digest_errors

/// Covers: XA-03, BRANCH-FINGERPRINT-FROM-SECRET-SUCCESS
/// Contract: InputFingerprint::from_secret_wrapper computes a deterministic domain-separated KMAC256 fingerprint without exposing raw secret bytes.
/// Arrange: two SecretWrapper instances holding distinct 20-byte ASCII secrets under PieceGroupKey.
/// Act: derive InputFingerprint values for both wrappers and for an altered public_context.
/// Assert: identical inputs match, distinct secret bytes or contexts differ, and Debug rendering omits raw secret ASCII.
#[test]
fn input_fingerprint_from_secret_wrapper_derives_secret_safe_digest() {
    // Arrange
    let alpha_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 20,
        }),
        secret_bytes: Some(b"SECRET_ALPHA_PAYLOAD".to_vec()),
    });
    let bravo_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 20,
        }),
        secret_bytes: Some(b"SECRET_BRAVO_PAYLOAD".to_vec()),
    });

    // Act
    let first = InputFingerprint::from_secret_wrapper(build_secret_input_fingerprint_params(
        &alpha_secret,
        Default::default(),
    ))
    .expect("valid secret fingerprinting succeeds");
    let repeated = InputFingerprint::from_secret_wrapper(build_secret_input_fingerprint_params(
        &alpha_secret,
        Default::default(),
    ))
    .expect("repeated secret fingerprinting succeeds");
    let other_secret = InputFingerprint::from_secret_wrapper(
        build_secret_input_fingerprint_params(&bravo_secret, Default::default()),
    )
    .expect("distinct secret fingerprinting succeeds");
    let other_context =
        InputFingerprint::from_secret_wrapper(build_secret_input_fingerprint_params(
            &alpha_secret,
            SecretInputFingerprintParamsOverrides {
                public_context: Some(b"alternate-stage-context"),
                ..Default::default()
            },
        ))
        .expect("distinct context fingerprinting succeeds");
    let debug_rendered = format!("{first:?}");

    // Assert
    assert_eq!(first, repeated);
    assert_ne!(first, other_secret);
    assert_ne!(first, other_context);
    assert!(!debug_rendered.contains("SECRET_ALPHA"));
} // input_fingerprint_from_secret_wrapper_derives_secret_safe_digest

/// Covers: XA-03, BRANCH-FINGERPRINT-COMPONENTS-EMPTY-KEY, BRANCH-FINGERPRINT-COMPONENTS-KEY-EXCEEDS-MAXIMUM, BRANCH-FINGERPRINT-COMPONENTS-EMPTY-CUSTOMIZATION, BRANCH-FINGERPRINT-COMPONENTS-CUSTOMIZATION-EXCEEDS-MAXIMUM, BRANCH-FINGERPRINT-COMPONENTS-EMPTY-INPUT, BRANCH-FINGERPRINT-COMPONENTS-PUBLIC-INPUT-EXCEEDS-MAXIMUM, BRANCH-FINGERPRINT-COMPONENTS-SECRET-COUNT-EXCEEDS-MAXIMUM
/// Contract: InputFingerprint::from_components refuses empty/oversized keys, empty/oversized customizations, vacuous inputs, oversized public bytes, and oversized secret digest slices.
/// Arrange: table of seven CompositeInputFingerprintParams cases exercising each bound violation.
/// Act: invoke InputFingerprint::from_components on each case.
/// Assert: each case fails with its exact typed IdempotencyPrimitiveError variant.
#[test]
fn input_fingerprint_from_components_refuses_invalid_bounds() {
    // Arrange
    let oversized_key = vec![0xAA_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];
    let oversized_customization = vec![0xBB_u8; MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH + 1];
    let oversized_public_input = vec![0xCC_u8; MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH + 1];
    let oversized_secret_digests =
        vec![build_keyed_digest(Default::default()); MAX_FINGERPRINT_SECRET_DIGEST_COUNT + 1];

    let cases = [
        (
            "BRANCH-FINGERPRINT-COMPONENTS-EMPTY-KEY",
            build_composite_input_fingerprint_params(CompositeInputFingerprintParamsOverrides {
                digest_key: Some(b""),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey,
        ),
        (
            "BRANCH-FINGERPRINT-COMPONENTS-KEY-EXCEEDS-MAXIMUM",
            build_composite_input_fingerprint_params(CompositeInputFingerprintParamsOverrides {
                digest_key: Some(&oversized_key),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::FingerprintDigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-FINGERPRINT-COMPONENTS-EMPTY-CUSTOMIZATION",
            build_composite_input_fingerprint_params(CompositeInputFingerprintParamsOverrides {
                customization: Some(b""),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::EmptyFingerprintCustomization,
        ),
        (
            "BRANCH-FINGERPRINT-COMPONENTS-CUSTOMIZATION-EXCEEDS-MAXIMUM",
            build_composite_input_fingerprint_params(CompositeInputFingerprintParamsOverrides {
                customization: Some(&oversized_customization),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::FingerprintCustomizationExceedsMaximum {
                actual_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-FINGERPRINT-COMPONENTS-EMPTY-INPUT",
            build_composite_input_fingerprint_params(CompositeInputFingerprintParamsOverrides {
                public_input_bytes: Some(b""),
                secret_digests: Some(&[]),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::EmptyFingerprintInput,
        ),
        (
            "BRANCH-FINGERPRINT-COMPONENTS-PUBLIC-INPUT-EXCEEDS-MAXIMUM",
            build_composite_input_fingerprint_params(CompositeInputFingerprintParamsOverrides {
                public_input_bytes: Some(&oversized_public_input),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::FingerprintPublicInputExceedsMaximum {
                actual_byte_length: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH + 1,
                max_byte_length: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-FINGERPRINT-COMPONENTS-SECRET-COUNT-EXCEEDS-MAXIMUM",
            build_composite_input_fingerprint_params(CompositeInputFingerprintParamsOverrides {
                secret_digests: Some(&oversized_secret_digests),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::FingerprintSecretDigestCountExceedsMaximum {
                actual_count: MAX_FINGERPRINT_SECRET_DIGEST_COUNT + 1,
                max_count: MAX_FINGERPRINT_SECRET_DIGEST_COUNT,
            },
        ),
    ];

    // Act / Assert
    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = InputFingerprint::from_components(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // input_fingerprint_from_components_refuses_invalid_bounds

/// Covers: XA-03, BRANCH-FINGERPRINT-COMPONENTS-SUCCESS
/// Contract: InputFingerprint::from_components derives a deterministic KMAC256 fingerprint across public bytes and ordered secret digests.
/// Arrange: public-only, secret-only, max-64-secret, and ordered two-secret CompositeInputFingerprintParams instances.
/// Act: compute composite fingerprints across identical, reordered, and domain-varied inputs.
/// Assert: public-only, secret-only, and 64-secret-digest inputs succeed, identical calls match, and reordering secret digests or altering public bytes, secret-digest count, or customization changes the output.
#[test]
fn input_fingerprint_from_components_derives_domain_separated_composite_digest() {
    // Arrange
    let digest_one = build_keyed_digest(KeyedDigestOverrides {
        bytes: Some([0x11_u8; KEYED_DIGEST_BYTE_LENGTH]),
    });
    let digest_two = build_keyed_digest(KeyedDigestOverrides {
        bytes: Some([0x22_u8; KEYED_DIGEST_BYTE_LENGTH]),
    });
    let forward_digests = [digest_one, digest_two];
    let reversed_digests = [digest_two, digest_one];
    let max_digests = [digest_one; MAX_FINGERPRINT_SECRET_DIGEST_COUNT];

    // Act
    let public_only = InputFingerprint::from_components(build_composite_input_fingerprint_params(
        CompositeInputFingerprintParamsOverrides {
            public_input_bytes: Some(b"public-envelope-only"),
            secret_digests: Some(&[]),
            ..Default::default()
        },
    ))
    .expect("public-only composite input succeeds");
    let secret_only = InputFingerprint::from_components(build_composite_input_fingerprint_params(
        CompositeInputFingerprintParamsOverrides {
            public_input_bytes: Some(b""),
            secret_digests: Some(&forward_digests),
            ..Default::default()
        },
    ))
    .expect("secret-only composite input succeeds");
    let max_count = InputFingerprint::from_components(build_composite_input_fingerprint_params(
        CompositeInputFingerprintParamsOverrides {
            public_input_bytes: Some(b""),
            secret_digests: Some(&max_digests),
            ..Default::default()
        },
    ))
    .expect("64 secret digests at maximum count bound succeed");
    let forward = InputFingerprint::from_components(build_composite_input_fingerprint_params(
        CompositeInputFingerprintParamsOverrides {
            public_input_bytes: Some(b"stage-header"),
            secret_digests: Some(&forward_digests),
            ..Default::default()
        },
    ))
    .expect("composite input succeeds");
    let forward_repeat = InputFingerprint::from_components(
        build_composite_input_fingerprint_params(CompositeInputFingerprintParamsOverrides {
            public_input_bytes: Some(b"stage-header"),
            secret_digests: Some(&forward_digests),
            ..Default::default()
        }),
    )
    .expect("repeated composite input succeeds");
    let reversed = InputFingerprint::from_components(build_composite_input_fingerprint_params(
        CompositeInputFingerprintParamsOverrides {
            public_input_bytes: Some(b"stage-header"),
            secret_digests: Some(&reversed_digests),
            ..Default::default()
        },
    ))
    .expect("reversed secret digests succeed");
    let alternate_customization = InputFingerprint::from_components(
        build_composite_input_fingerprint_params(CompositeInputFingerprintParamsOverrides {
            customization: Some(b"chaintorrent.idempotency.composite.alt.v1"),
            public_input_bytes: Some(b"stage-header"),
            secret_digests: Some(&forward_digests),
            ..Default::default()
        }),
    )
    .expect("alternate customization composite input succeeds");

    // Assert
    assert_eq!(forward, forward_repeat);
    assert_ne!(forward, reversed);
    assert_ne!(forward, public_only);
    assert_ne!(forward, secret_only);
    assert_ne!(secret_only, max_count);
    assert_ne!(forward, alternate_customization);
} // input_fingerprint_from_components_derives_domain_separated_composite_digest

/// Covers: XA-03, BRANCH-FINGERPRINT-VERIFY-MATCH, BRANCH-FINGERPRINT-VERIFY-MISMATCH
/// Contract: InputFingerprint::verify_matches returns Ok(*self) on matching candidates and Err(InputFingerprintMismatch) on divergent candidates.
/// Arrange: recorded and matching fingerprints with 0x31 bytes and a divergent fingerprint with 0x32 bytes.
/// Act: evaluate recorded.verify_matches(&matching) and recorded.verify_matches(&divergent).
/// Assert: matching returns Ok(recorded) and divergent returns Err(IdempotencyPrimitiveError::InputFingerprintMismatch).
#[test]
fn input_fingerprint_verify_matches_accepts_equal_and_rejects_divergent_digest() {
    // Arrange
    let recorded = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x31_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let matching = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x31_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let divergent = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x32_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });

    // Act
    let match_outcome = recorded.verify_matches(&matching);
    let mismatch_outcome = recorded.verify_matches(&divergent);

    // Assert
    assert_eq!(match_outcome, Ok(recorded));
    assert_eq!(
        mismatch_outcome,
        Err(IdempotencyPrimitiveError::InputFingerprintMismatch)
    );
} // input_fingerprint_verify_matches_accepts_equal_and_rejects_divergent_digest
