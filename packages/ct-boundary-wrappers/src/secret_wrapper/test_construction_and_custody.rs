//! Unit tests proving construction, descriptor-inspection, in-place borrow, and custody-gating branches of [`super`].

use super::interface::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper,
    SecretWrapperError,
};
use super::mock::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
    build_secret_wrapper_constructor_params,
};
use super::test::{clear_scrubbed_snapshots, take_scrubbed_snapshots};

/// Covers: CR-07, BRANCH-TRY-NEW-ZERO-DECLARED-LENGTH, BRANCH-TRY-NEW-DECLARED-LENGTH-EXCEEDS-MAXIMUM, BRANCH-TRY-NEW-BYTE-LENGTH-MISMATCH
/// Contract: SecretWrapper::try_new rejects zero declared length, declared length exceeding MAX_SECRET_BYTE_LENGTH, and secret byte length mismatch, zeroizing params.secret_bytes in place before returning the typed error.
/// Arrange: table of built constructor params covering zero declared length, MAX_SECRET_BYTE_LENGTH + 1 declared length, and mismatched 5-byte payload against 32-byte declared length, each carrying non-zero secret bytes.
/// Act: call SecretWrapper::try_new on each invalid constructor parameter case.
/// Assert: each case returns its exact typed SecretWrapperError variant and zeroizes its rejected secret byte buffer in place.
#[test]
fn try_new_refuses_invalid_bounds_and_zeroizes_payload() {
    // Arrange
    let cases = [
        (
            "BRANCH-TRY-NEW-ZERO-DECLARED-LENGTH",
            build_secret_wrapper_constructor_params(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 0,
                }),
                secret_bytes: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            }),
            SecretWrapperError::ZeroDeclaredByteLength,
            vec![0_u8; 4],
        ),
        (
            "BRANCH-TRY-NEW-DECLARED-LENGTH-EXCEEDS-MAXIMUM",
            build_secret_wrapper_constructor_params(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: MAX_SECRET_BYTE_LENGTH + 1,
                }),
                secret_bytes: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
            }),
            SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: MAX_SECRET_BYTE_LENGTH + 1,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
            vec![0_u8; 4],
        ),
        (
            "BRANCH-TRY-NEW-BYTE-LENGTH-MISMATCH",
            build_secret_wrapper_constructor_params(SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(vec![0x11, 0x22, 0x33, 0x44, 0x55]),
                ..Default::default()
            }),
            SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 32,
                actual_byte_length: 5,
            },
            vec![0_u8; 5],
        ),
    ];

    for (case_name, params, expected_error, expected_scrubbed) in cases {
        clear_scrubbed_snapshots();

        // Act
        let result = SecretWrapper::try_new(params);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
        assert_eq!(
            take_scrubbed_snapshots(),
            vec![expected_scrubbed],
            "{case_name}"
        );
    }
} // try_new_refuses_invalid_bounds_and_zeroizes_payload

/// Covers: CR-07, BRANCH-TRY-NEW-VALID
/// Contract: SecretWrapper::try_new admits valid bounds [MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH] and moves secret_bytes without reallocating.
/// Arrange: constructor params at MIN_SECRET_BYTE_LENGTH (1 byte) tracking its initial heap allocation pointer.
/// Act: call SecretWrapper::try_new.
/// Assert: returns Ok(SecretWrapper) preserving the exact heap allocation pointer and byte content.
#[test]
fn try_new_admits_valid_payload_and_moves_allocation_in_place() {
    // Arrange
    let params = build_secret_wrapper_constructor_params(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: MIN_SECRET_BYTE_LENGTH,
        }),
        secret_bytes: Some(vec![0x7F]),
    });
    let original_ptr = params.secret_bytes.as_ptr();

    // Act
    let wrapper = SecretWrapper::try_new(params).expect("minimum length 1-byte secret is valid");

    // Assert
    assert_eq!(wrapper.expose_secret_bytes(), &[0x7F]);
    assert_eq!(wrapper.expose_secret_bytes().as_ptr(), original_ptr);
} // try_new_admits_valid_payload_and_moves_allocation_in_place

/// Covers: CR-07, BRANCH-INSPECT-FORM-DESCRIPTOR
/// Contract: SecretWrapper::form_descriptor returns the wrapper's closed SecretFormDescriptor by value.
/// Arrange: built SecretWrapper overridden with PublisherDerivationSeed of length 48.
/// Act: call SecretWrapper::form_descriptor.
/// Assert: returned descriptor equals SecretFormDescriptor::PublisherDerivationSeed { declared_byte_length: 48 }.
#[test]
fn form_descriptor_returns_stored_descriptor_by_value() {
    // Arrange
    let expected = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 48,
    };
    let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(expected),
        ..Default::default()
    });

    // Act
    let actual = wrapper.form_descriptor();

    // Assert
    assert_eq!(actual, expected);
} // form_descriptor_returns_stored_descriptor_by_value

/// Covers: CR-07, BRANCH-EXPOSE-SECRET-BYTES-BORROW
/// Contract: SecretWrapper::expose_secret_bytes borrows the private secret slice in place with exact declared length and zero reallocation.
/// Arrange: built SecretWrapper with 6 distinct secret bytes.
/// Act: call expose_secret_bytes twice on the shared wrapper reference.
/// Assert: both borrows equal the exact 6-byte slice, slice length matches declared_byte_length, and both borrows share the identical memory address.
#[test]
fn expose_secret_bytes_borrows_private_slice_in_place() {
    // Arrange
    let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::CipherState {
            declared_byte_length: 6,
        }),
        secret_bytes: Some(vec![0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F]),
    });

    // Act
    let first_borrow = wrapper.expose_secret_bytes();
    let second_borrow = wrapper.expose_secret_bytes();

    // Assert
    assert_eq!(first_borrow, &[0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F]);
    assert_eq!(second_borrow, &[0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F]);
    assert_eq!(
        first_borrow.len(),
        wrapper.form_descriptor().declared_byte_length()
    );
    assert_eq!(first_borrow.as_ptr(), second_borrow.as_ptr());
} // expose_secret_bytes_borrows_private_slice_in_place

/// Covers: CR-07, BRANCH-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY
/// Contract: SecretWrapper::expose_for_custody refuses persistence exposure on every MemoryOnly material kind.
/// Arrange: 9 SecretWrapper instances spanning every MemoryOnly SecretFormDescriptor variant (including DecryptedCredential and PieceGroupKey).
/// Act: call expose_for_custody on each memory-only wrapper.
/// Assert: every call returns Err(MemoryOnlySecretPersistenceRefused { material_kind }) matching that wrapper's kind.
#[test]
fn expose_for_custody_refuses_all_memory_only_secret_kinds() {
    // Arrange
    let memory_only_descriptors = [
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::CipherState {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::TrapdoorSetupIntermediate {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 16,
        },
    ];
    let wrappers: Vec<SecretWrapper> = memory_only_descriptors
        .into_iter()
        .map(|descriptor| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(descriptor),
                ..Default::default()
            })
        })
        .collect();

    // Act
    let outcomes: Vec<Result<&[u8], SecretWrapperError>> = wrappers
        .iter()
        .map(SecretWrapper::expose_for_custody)
        .collect();

    // Assert
    for (wrapper, outcome) in wrappers.iter().zip(outcomes) {
        assert_eq!(
            outcome,
            Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: wrapper.form_descriptor().material_kind(),
            })
        );
    }
} // expose_for_custody_refuses_all_memory_only_secret_kinds

/// Covers: CR-07, BRANCH-EXPOSE-FOR-CUSTODY-ADMITTED
/// Contract: SecretWrapper::expose_for_custody admits every CustodyProtected material kind and borrows the private slice in place.
/// Arrange: 7 SecretWrapper instances spanning every CustodyProtected SecretFormDescriptor variant with 4 known bytes.
/// Act: call expose_for_custody on each custody-protected wrapper.
/// Assert: every call returns Ok(&[0x31, 0x32, 0x33, 0x34]) borrowing the identical pointer as expose_secret_bytes.
#[test]
fn expose_for_custody_admits_all_custody_protected_secret_kinds() {
    // Arrange
    let protected_descriptors = [
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: 4,
        },
    ];
    let wrappers: Vec<SecretWrapper> = protected_descriptors
        .into_iter()
        .map(|descriptor| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(descriptor),
                secret_bytes: Some(vec![0x31, 0x32, 0x33, 0x34]),
            })
        })
        .collect();

    // Act
    let outcomes: Vec<Result<&[u8], SecretWrapperError>> = wrappers
        .iter()
        .map(SecretWrapper::expose_for_custody)
        .collect();

    // Assert
    for (wrapper, outcome) in wrappers.iter().zip(outcomes) {
        let slice = outcome.expect("custody-protected material is admitted");
        assert_eq!(slice, &[0x31, 0x32, 0x33, 0x34]);
        assert_eq!(slice.as_ptr(), wrapper.expose_secret_bytes().as_ptr());
    }
} // expose_for_custody_admits_all_custody_protected_secret_kinds
