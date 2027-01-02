//! Unit tests for [`super::SingleUseWrapper::try_new`] construction validation and refusal payload scrubbing.

use crate::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use super::interface::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind, SingleUseWrapper,
    SingleUseWrapperError,
};
use super::mock::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper_constructor_params,
};
use super::test_commit_digest_and_lifecycle::take_scrubbed_public_slices;

/// Covers: CR-07@v2, FF-04, BRANCH-TRY-NEW-SECRET-FORM-MISMATCH@v2, BRANCH-TRY-NEW-PAYLOAD-KIND-MISMATCH, BRANCH-TRY-NEW-PUBLIC-ZERO-DECLARED-LENGTH, BRANCH-TRY-NEW-PUBLIC-DECLARED-LENGTH-EXCEEDS-MAXIMUM, BRANCH-TRY-NEW-PUBLIC-BYTE-LENGTH-MISMATCH
/// Contract: SingleUseWrapper::try_new rejects secret form mismatches, secret-vs-public payload kind mismatches, and invalid PublicUnscoped byte-length bounds or mismatches, scrubbing and dropping rejected material prior to error return.
/// Arrange: a 7-row case table of SingleUseWrapperConstructorParams covering secret material-kind and byte-length mismatches, secret-with-public and public-with-secret payload kind mismatches, zero declared public length, oversized declared public length, and public actual-vs-declared byte-length mismatch.
/// Act: clear scrubbed-public-slice observations and invoke SingleUseWrapper::try_new once per row.
/// Assert: every row returns its exact whole SingleUseWrapperError variant and records the expected scrubbed public byte slice observation.
#[test]
fn try_new_refuses_invalid_inputs_and_scrubs_material() {
    // Arrange
    let oversized_length = MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1);
    let cases = [
        (
            "BRANCH-TRY-NEW-SECRET-FORM-MISMATCH@v2 (material kind)",
            build_single_use_wrapper_constructor_params(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::PieceGroupKey {
                            declared_byte_length: 16,
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: None,
                        },
                    ))),
                },
            ),
            SingleUseWrapperError::SecretFormMismatch {
                declared_secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 16,
                },
                actual_secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 16,
                },
            },
            Vec::<Vec<u8>>::new(),
        ),
        (
            "BRANCH-TRY-NEW-SECRET-FORM-MISMATCH@v2 (byte length)",
            build_single_use_wrapper_constructor_params(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::PieceGroupKey {
                            declared_byte_length: 32,
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: None,
                        },
                    ))),
                },
            ),
            SingleUseWrapperError::SecretFormMismatch {
                declared_secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 32,
                },
                actual_secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 16,
                },
            },
            Vec::<Vec<u8>>::new(),
        ),
        (
            "BRANCH-TRY-NEW-PAYLOAD-KIND-MISMATCH (secret form with public material)",
            build_single_use_wrapper_constructor_params(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::WrappingKey {
                            declared_byte_length: 4,
                        },
                    }),
                    material: Some(SingleUseMaterial::Public(vec![0x41, 0x42, 0x43, 0x44])),
                },
            ),
            SingleUseWrapperError::PayloadKindMismatch {
                expected_kind: SingleUsePayloadKind::Secret,
                actual_kind: SingleUsePayloadKind::Public,
            },
            vec![vec![0_u8; 4]],
        ),
        (
            "BRANCH-TRY-NEW-PAYLOAD-KIND-MISMATCH (public form with secret material)",
            build_single_use_wrapper_constructor_params(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                        declared_byte_length: 32,
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        Default::default(),
                    ))),
                },
            ),
            SingleUseWrapperError::PayloadKindMismatch {
                expected_kind: SingleUsePayloadKind::Public,
                actual_kind: SingleUsePayloadKind::Secret,
            },
            Vec::<Vec<u8>>::new(),
        ),
        (
            "BRANCH-TRY-NEW-PUBLIC-ZERO-DECLARED-LENGTH",
            build_single_use_wrapper_constructor_params(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 0,
                    }),
                    material: Some(SingleUseMaterial::Public(vec![0x9A, 0x9B, 0x9C])),
                },
            ),
            SingleUseWrapperError::ZeroDeclaredByteLength,
            vec![vec![0_u8; 3]],
        ),
        (
            "BRANCH-TRY-NEW-PUBLIC-DECLARED-LENGTH-EXCEEDS-MAXIMUM",
            build_single_use_wrapper_constructor_params(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        declared_byte_length: oversized_length,
                    }),
                    material: Some(SingleUseMaterial::Public(vec![0x77, 0x88, 0x99, 0xAA])),
                },
            ),
            SingleUseWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: oversized_length,
                max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
            },
            vec![vec![0_u8; 4]],
        ),
        (
            "BRANCH-TRY-NEW-PUBLIC-BYTE-LENGTH-MISMATCH",
            build_single_use_wrapper_constructor_params(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                        declared_byte_length: 8,
                    }),
                    material: Some(SingleUseMaterial::Public(vec![
                        0x11, 0x22, 0x33, 0x44, 0x55,
                    ])),
                },
            ),
            SingleUseWrapperError::ByteLengthMismatch {
                declared_byte_length: 8,
                actual_byte_length: 5,
            },
            vec![vec![0_u8; 5]],
        ),
    ];

    for (case_name, params, expected_error, expected_scrubbed) in cases {
        let _ = take_scrubbed_public_slices();

        // Act
        let result = SingleUseWrapper::try_new(params);
        let scrubbed = take_scrubbed_public_slices();

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
        assert_eq!(scrubbed, expected_scrubbed, "{case_name}");
    }
} // try_new_refuses_invalid_inputs_and_scrubs_material

/// Covers: CR-07@v2, FF-04, BRANCH-TRY-NEW-VALID@v2
/// Contract: SingleUseWrapper::try_new admits matching secret_form and bounded PublicUnscoped payloads without reallocating heap buffers.
/// Arrange: build a 6-byte SecretWrapper and a 5-byte PublicUnscoped Vec<u8>, record their slice pointers, and assemble matching constructor params.
/// Act: invoke SingleUseWrapper::try_new on both parameter structs.
/// Assert: MIN_SINGLE_USE_BYTE_LENGTH equals 1, and both return Ok(SingleUseWrapper) carrying declared form descriptors, exact payload bytes, and identical heap buffer addresses.
#[test]
fn try_new_admits_matching_secret_form_without_reallocating_secret_buffer() {
    // Arrange
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 6,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC]),
    });
    let original_secret_ptr = secret.expose_secret_bytes().as_ptr();
    let secret_params =
        build_single_use_wrapper_constructor_params(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(secret)),
        });

    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 5,
    };
    let public_bytes = vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let original_public_ptr = public_bytes.as_ptr();
    let public_params =
        build_single_use_wrapper_constructor_params(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(public_bytes)),
        });

    // Act
    let wrapper = SingleUseWrapper::try_new(secret_params)
        .expect("matching single-use and secret form descriptors succeed");
    let public_wrapper = SingleUseWrapper::try_new(public_params)
        .expect("bounded matching PublicUnscoped parameters succeed");

    // Assert
    assert_eq!(MIN_SINGLE_USE_BYTE_LENGTH, 1);
    assert_eq!(wrapper.form_descriptor(), single_use_form);
    assert_eq!(
        wrapper.expose_secret_bytes(),
        &[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC]
    );
    assert!(std::ptr::eq(
        wrapper.expose_secret_bytes().as_ptr(),
        original_secret_ptr
    ));
    assert_eq!(public_wrapper.form_descriptor(), public_form);
    assert_eq!(
        public_wrapper.expose_secret_bytes(),
        &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE]
    );
    assert!(std::ptr::eq(
        public_wrapper.expose_secret_bytes().as_ptr(),
        original_public_ptr
    ));
} // try_new_admits_matching_secret_form_without_reallocating_secret_buffer
