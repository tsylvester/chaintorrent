//! Unit tests proving `KMAC256` keyed-digest, diagnostic-rendering, lifecycle-zeroization, error-formatting, and constant-time equality branches of [`super`].

use std::error::Error;

use subtle::ConstantTimeEq;
use tiny_keccak::{Hasher, Kmac};

use super::interface::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_CONTEXT_BYTE_LENGTH, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
    MAX_DIGEST_KEY_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapper, SecretWrapperError,
};
use super::mock::{
    KeyedDigestOverrides, KeyedDigestParamsOverrides, SecretWrapperConstructorParamsOverrides,
    build_keyed_digest, build_keyed_digest_params, build_secret_wrapper,
};
use super::test::{clear_scrubbed_snapshots, take_scrubbed_snapshots};

/// Covers: IW-04, BRANCH-KEYED-DIGEST-EMPTY-KEY, BRANCH-KEYED-DIGEST-KEY-EXCEEDS-MAXIMUM, BRANCH-KEYED-DIGEST-EMPTY-CUSTOMIZATION, BRANCH-KEYED-DIGEST-CUSTOMIZATION-EXCEEDS-MAXIMUM, BRANCH-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM
/// Contract: SecretWrapper::keyed_digest refuses empty or oversized digest_key, empty or oversized customization, and oversized context before sponge initialization.
/// Arrange: built SecretWrapper and a 5-row table of KeyedDigestParams each overriding one bound-violating slice.
/// Act: call SecretWrapper::keyed_digest on each invalid KeyedDigestParams row.
/// Assert: each row returns its exact typed SecretWrapperError bound-violation variant.
#[test]
fn keyed_digest_refuses_invalid_parameter_bounds() {
    // Arrange
    let wrapper = build_secret_wrapper(Default::default());
    let oversized_key = vec![0x41_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];
    let oversized_customization = vec![0x42_u8; MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH + 1];
    let oversized_context = vec![0x43_u8; MAX_DIGEST_CONTEXT_BYTE_LENGTH + 1];
    let cases = [
        (
            "BRANCH-KEYED-DIGEST-EMPTY-KEY",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                digest_key: Some(&[]),
                ..Default::default()
            }),
            SecretWrapperError::EmptyDigestKey,
        ),
        (
            "BRANCH-KEYED-DIGEST-KEY-EXCEEDS-MAXIMUM",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                digest_key: Some(&oversized_key),
                ..Default::default()
            }),
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-KEYED-DIGEST-EMPTY-CUSTOMIZATION",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                customization: Some(&[]),
                ..Default::default()
            }),
            SecretWrapperError::EmptyDigestCustomization,
        ),
        (
            "BRANCH-KEYED-DIGEST-CUSTOMIZATION-EXCEEDS-MAXIMUM",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                customization: Some(&oversized_customization),
                ..Default::default()
            }),
            SecretWrapperError::DigestCustomizationExceedsMaximum {
                actual_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM",
            build_keyed_digest_params(KeyedDigestParamsOverrides {
                context: Some(&oversized_context),
                ..Default::default()
            }),
            SecretWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: MAX_DIGEST_CONTEXT_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_CONTEXT_BYTE_LENGTH,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let result = wrapper.keyed_digest(params);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // keyed_digest_refuses_invalid_parameter_bounds

/// Covers: CR-07, IW-04, BRANCH-KEYED-DIGEST-SUCCESS
/// Contract: SecretWrapper::keyed_digest computes a 64-byte KMAC256 digest over injective framing [kind_tag, custody_tag, declared_len_u32_le, context_len_u32_le, context, secret_bytes].
/// Arrange: IssuanceSecret (tag 4, custody tag 1, len 3) with bytes [0xAA, 0xBB, 0xCC], context [0x10, 0x20], default built KeyedDigest, counterfactual boundary-shifted and different-kind wrappers, and maximum-bound plus empty-context parameter slices.
/// Act: compute keyed_digest on the primary wrapper, boundary-shifted counterfactual, different-kind counterfactual, maximum-bound parameters, and empty-context parameters.
/// Assert: primary digest equals independent flat-frame KMAC256 reference and differs from the default built digest, boundary-shifted digest, and different-kind digest, and maximum-bound and empty-context digests both succeed and differ.
#[test]
fn keyed_digest_produces_injective_domain_separated_kmac256_output() {
    // Arrange
    let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 3,
        }),
        secret_bytes: Some(vec![0xAA, 0xBB, 0xCC]),
    });
    let shifted_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 2,
        }),
        secret_bytes: Some(vec![0xBB, 0xCC]),
    });
    let different_kind_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 3,
        }),
        secret_bytes: Some(vec![0xAA, 0xBB, 0xCC]),
    });
    let params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(b"kmac-test-key"),
        customization: Some(b"kmac-test-domain"),
        context: Some(&[0x10, 0x20]),
    });
    let shifted_params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(b"kmac-test-key"),
        customization: Some(b"kmac-test-domain"),
        context: Some(&[0x10, 0x20, 0xAA]),
    });
    let max_key = vec![0x51_u8; MAX_DIGEST_KEY_BYTE_LENGTH];
    let max_customization = vec![0x52_u8; MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH];
    let max_context = vec![0x53_u8; MAX_DIGEST_CONTEXT_BYTE_LENGTH];
    let max_bound_params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(&max_key),
        customization: Some(&max_customization),
        context: Some(&max_context),
    });
    let empty_context_params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        context: Some(&[]),
        ..Default::default()
    });
    let literal_frame: [u8; 15] = [4, 1, 3, 0, 0, 0, 2, 0, 0, 0, 0x10, 0x20, 0xAA, 0xBB, 0xCC];
    let mut reference_kmac = Kmac::v256(b"kmac-test-key", b"kmac-test-domain");
    reference_kmac.update(&literal_frame);
    let mut expected_bytes = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    reference_kmac.finalize(&mut expected_bytes);
    let expected_digest = build_keyed_digest(KeyedDigestOverrides {
        bytes: Some(expected_bytes),
    });
    let default_built_digest = build_keyed_digest(Default::default());

    // Act
    let digest = wrapper
        .keyed_digest(params)
        .expect("valid params compute digest");
    let shifted_digest = shifted_wrapper
        .keyed_digest(shifted_params)
        .expect("shifted boundary params compute digest");
    let different_kind_digest = different_kind_wrapper
        .keyed_digest(params)
        .expect("different kind computes digest");
    let max_bound_digest = wrapper
        .keyed_digest(max_bound_params)
        .expect("maximum-bound slices are admitted");
    let empty_context_digest = wrapper
        .keyed_digest(empty_context_params)
        .expect("empty context slice is admitted");

    // Assert
    assert_eq!(digest, expected_digest);
    assert_ne!(digest, default_built_digest);
    assert_ne!(digest, shifted_digest);
    assert_ne!(digest, different_kind_digest);
    assert_ne!(max_bound_digest, empty_context_digest);
} // keyed_digest_produces_injective_domain_separated_kmac256_output

/// Covers: CR-07, IW-04, BRANCH-DEBUG-FORM-DESCRIPTOR-ONLY
/// Contract: Debug on SecretWrapper emits struct diagnostic output containing form_descriptor alone and zero secret byte data.
/// Arrange: two SecretWrapper instances sharing PieceGroupKey(18B) descriptor but holding distinct ASCII secrets.
/// Act: format both wrappers via Debug ({:?}).
/// Assert: both render the identical form-descriptor-only string and omit every secret marker.
#[test]
fn debug_formats_form_descriptor_only_without_leaking_secret_bytes() {
    // Arrange
    let descriptor = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 18,
    };
    let alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(descriptor),
        secret_bytes: Some(b"SECRET_ALPHA_12345".to_vec()),
    });
    let bravo = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(descriptor),
        secret_bytes: Some(b"SECRET_BRAVO_67890".to_vec()),
    });

    // Act
    let alpha_debug = format!("{alpha:?}");
    let bravo_debug = format!("{bravo:?}");

    // Assert
    assert_eq!(
        alpha_debug,
        "SecretWrapper { form_descriptor: PieceGroupKey { declared_byte_length: 18 } }"
    );
    assert_eq!(alpha_debug, bravo_debug);
    assert!(!alpha_debug.contains("SECRET_ALPHA"));
} // debug_formats_form_descriptor_only_without_leaking_secret_bytes

/// Covers: CR-07, IW-04, BRANCH-DISPLAY-FORM-DESCRIPTOR-ONLY
/// Contract: Display on SecretWrapper formats SecretWrapper(<form_descriptor>) and never reads or emits secret bytes.
/// Arrange: two SecretWrapper instances sharing DecryptedCredential(18B) descriptor with distinct ASCII secrets.
/// Act: format both wrappers via Display ({}).
/// Assert: both render "SecretWrapper(decrypted_credential:memory_only:18B)" identically and omit secret bytes.
#[test]
fn display_formats_form_descriptor_only_without_leaking_secret_bytes() {
    // Arrange
    let descriptor = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 18,
    };
    let alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(descriptor),
        secret_bytes: Some(b"CREDENTIAL_ONE_999".to_vec()),
    });
    let bravo = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(descriptor),
        secret_bytes: Some(b"CREDENTIAL_TWO_888".to_vec()),
    });

    // Act
    let alpha_display = format!("{alpha}");
    let bravo_display = format!("{bravo}");

    // Assert
    assert_eq!(
        alpha_display,
        "SecretWrapper(decrypted_credential:memory_only:18B)"
    );
    assert_eq!(alpha_display, bravo_display);
    assert!(!alpha_display.contains("CREDENTIAL_ONE"));
} // display_formats_form_descriptor_only_without_leaking_secret_bytes

/// Covers: CR-07, BRANCH-CLONE-INDEPENDENT-ZEROIZING-CUSTODY
/// Contract: Clone::clone allocates an independent private Vec<u8> buffer under its own zeroize-on-drop custody without reference-sharing.
/// Arrange: built 4-byte SecretWrapper with non-zero bytes [0x91, 0x92, 0x93, 0x94].
/// Act: clone the wrapper, drop the clone, inspect the surviving original, then drop the original.
/// Assert: clone and original have distinct heap pointers, dropping the clone zeroizes its 4-byte buffer while leaving original intact, and dropping original zeroizes its 4-byte buffer.
#[test]
fn clone_allocates_independent_buffer_with_independent_zeroize_on_drop() {
    // Arrange
    clear_scrubbed_snapshots();
    let original = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 4,
        }),
        secret_bytes: Some(vec![0x91, 0x92, 0x93, 0x94]),
    });

    // Act
    let cloned = original.clone();
    let original_ptr = original.expose_secret_bytes().as_ptr();
    let cloned_ptr = cloned.expose_secret_bytes().as_ptr();
    drop(cloned);
    let after_clone_drop = take_scrubbed_snapshots();
    let surviving_bytes = original.expose_secret_bytes().to_vec();
    drop(original);
    let after_original_drop = take_scrubbed_snapshots();

    // Assert
    assert_ne!(original_ptr, cloned_ptr);
    assert_eq!(after_clone_drop, vec![vec![0_u8; 4]]);
    assert_eq!(surviving_bytes, vec![0x91, 0x92, 0x93, 0x94]);
    assert_eq!(after_original_drop, vec![vec![0_u8; 4]]);
} // clone_allocates_independent_buffer_with_independent_zeroize_on_drop

/// Covers: CR-07, BRANCH-DROP-ZEROIZES-SECRET-BYTES
/// Contract: Dropping SecretWrapper at scope exit or replacement overwrites every private secret byte with 0_u8 before deallocation.
/// Arrange: two SecretWrapper instances holding non-zero 5-byte and 3-byte secrets, plus compile-time ZeroizeOnDrop check.
/// Act: overwrite the first wrapper by replacement assignment and drop the second at scope exit.
/// Assert: initial slot held 5 bytes prior to replacement, both dropped buffers were zeroized to all-zero slices of lengths 5 and 3, and SecretWrapper implements ZeroizeOnDrop.
#[test]
fn drop_zeroizes_private_secret_bytes_on_replacement_and_scope_exit() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    // Arrange
    assert_zeroize_on_drop::<SecretWrapper>();
    clear_scrubbed_snapshots();
    let mut slot = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 5,
        }),
        secret_bytes: Some(vec![0xA1, 0xB2, 0xC3, 0xD4, 0xE5]),
    });
    let replacement = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::TrapdoorSetupIntermediate {
            declared_byte_length: 3,
        }),
        secret_bytes: Some(vec![0xF1, 0xF2, 0xF3]),
    });

    // Act
    let initial_len = slot.expose_secret_bytes().len();
    slot = replacement;
    drop(slot);

    // Assert
    assert_eq!(initial_len, 5);
    assert_eq!(
        take_scrubbed_snapshots(),
        vec![vec![0_u8; 5], vec![0_u8; 3]]
    );
} // drop_zeroizes_private_secret_bytes_on_replacement_and_scope_exit

/// Covers: CR-07, IW-04, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display on every SecretWrapperError variant writes a non-empty secret-free diagnostic message and implements Send + Sync + Error.
/// Arrange: all 9 SecretWrapperError variants.
/// Act: format each variant via Display and query std::error::Error::source.
/// Assert: each formatted string equals its exact secret-free diagnostic message, source() is None, and SecretWrapperError is Send + Sync + 'static.
#[test]
fn error_display_formats_all_variants_without_secret_material() {
    fn assert_thread_safe_error<T: Error + Send + Sync + 'static>() {}

    // Arrange
    assert_thread_safe_error::<SecretWrapperError>();
    let cases = [
        (
            SecretWrapperError::ZeroDeclaredByteLength,
            "secret form descriptor declared byte length must be at least 1",
        ),
        (
            SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: 9_000_000,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
            "secret form descriptor declared byte length 9000000 exceeds maximum 8388608",
        ),
        (
            SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 32,
                actual_byte_length: 16,
            },
            "secret byte length 16 does not match declared byte length 32",
        ),
        (
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
            "memory-only secret material kind decrypted_credential cannot be exposed for persistent custody",
        ),
        (
            SecretWrapperError::EmptyDigestKey,
            "keyed digest key must not be empty",
        ),
        (
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: 1025,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
            "keyed digest key byte length 1025 exceeds maximum 1024",
        ),
        (
            SecretWrapperError::EmptyDigestCustomization,
            "keyed digest customization domain tag must not be empty",
        ),
        (
            SecretWrapperError::DigestCustomizationExceedsMaximum {
                actual_byte_length: 257,
                max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
            },
            "keyed digest customization byte length 257 exceeds maximum 256",
        ),
        (
            SecretWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: 65_537,
                max_byte_length: MAX_DIGEST_CONTEXT_BYTE_LENGTH,
            },
            "keyed digest context byte length 65537 exceeds maximum 65536",
        ),
    ];

    // Act
    let rendered: Vec<(String, bool)> = cases
        .iter()
        .map(|(err, _)| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for ((_, expected_message), (message, has_no_source)) in cases.iter().zip(rendered) {
        assert_eq!(message, *expected_message);
        assert!(has_no_source);
    }
} // error_display_formats_all_variants_without_secret_material

/// Covers: CR-07, BRANCH-TEST-CT-EQ-MATCH
/// Contract: Under test/test-support configuration, ct_eq returns Choice(1_u8) and PartialEq::eq returns true when descriptor and secret bytes match.
/// Arrange: two independently built SecretWrapper instances with identical HolderSeed(4B) descriptor and identical bytes [0x01, 0x02, 0x03, 0x04].
/// Act: evaluate ConstantTimeEq::ct_eq and PartialEq::eq.
/// Assert: ct_eq.unwrap_u8() equals 1_u8 and left == right is true.
#[test]
fn test_constant_time_eq_matches_identical_descriptor_and_secret_bytes() {
    // Arrange
    let left = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 4,
        }),
        secret_bytes: Some(vec![0x01, 0x02, 0x03, 0x04]),
    });
    let right = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 4,
        }),
        secret_bytes: Some(vec![0x01, 0x02, 0x03, 0x04]),
    });

    // Act
    let choice = left.ct_eq(&right);
    let is_equal = left == right;

    // Assert
    assert_eq!(choice.unwrap_u8(), 1_u8);
    assert!(is_equal);
} // test_constant_time_eq_matches_identical_descriptor_and_secret_bytes

/// Covers: CR-07, BRANCH-TEST-CT-EQ-MISMATCH
/// Contract: Under test/test-support configuration, ct_eq returns Choice(0_u8) and PartialEq::eq returns false whenever descriptor kind, custody class, declared length, or any secret byte differs.
/// Arrange: baseline HolderSeed(4B) wrapper and four counterfactual wrappers differing individually in byte content, same-custody kind, cross-custody kind, and declared length.
/// Act: evaluate ConstantTimeEq::ct_eq and PartialEq::eq against all four counterfactuals.
/// Assert: every comparison yields Choice(0_u8) and false.
#[test]
fn test_constant_time_eq_rejects_descriptor_or_byte_differences() {
    // Arrange
    let base = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 4,
        }),
        secret_bytes: Some(vec![0x01, 0x02, 0x03, 0x04]),
    });
    let different_byte = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 4,
        }),
        secret_bytes: Some(vec![0x01, 0x02, 0x03, 0x05]),
    });
    let different_protected_kind = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 4,
        }),
        secret_bytes: Some(vec![0x01, 0x02, 0x03, 0x04]),
    });
    let different_custody_kind = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 4,
        }),
        secret_bytes: Some(vec![0x01, 0x02, 0x03, 0x04]),
    });
    let different_length = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 5,
        }),
        secret_bytes: Some(vec![0x01, 0x02, 0x03, 0x04, 0x00]),
    });
    let counterfactuals = [
        different_byte,
        different_protected_kind,
        different_custody_kind,
        different_length,
    ];

    // Act
    let results: Vec<(u8, bool)> = counterfactuals
        .iter()
        .map(|other| (base.ct_eq(other).unwrap_u8(), base == *other))
        .collect();

    // Assert
    assert_eq!(results, vec![(0_u8, false); 4]);
} // test_constant_time_eq_rejects_descriptor_or_byte_differences
