//! Unit tests for `#[cfg(any(test, feature = "test-support"))]` byte-borrow, custom single-use form wrapping, and memory-only custody builders.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperError,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use super::interface::LifecycleEncodingVersion;
use super::interface_error::LifecycleDeclarationError;
use super::interface_products::LifecycleCommandView;
use super::mock_products::{
    LifecycleAuthorizationReceiptParamsOverrides, LifecycleAuthorizationViewOverrides,
    LifecycleCommandProductConstructorParamsOverrides, LifecycleLockCommandViewOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    build_lifecycle_authorization_receipt_params, build_lifecycle_authorization_view,
    build_lifecycle_command_product, build_lifecycle_lock_command_view,
    build_memory_only_single_use_lifecycle_authorization_product,
    build_single_use_lifecycle_authorization_product,
    try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form,
    wrap_untrusted_lifecycle_command_bytes,
    wrap_untrusted_single_use_lifecycle_authorization_bytes,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-TEST-SUPPORT-ENCODED-BYTES-BORROW
/// Contract: LifecycleCommandProduct::encoded_bytes and SingleUseLifecycleAuthorizationProduct::encoded_bytes borrow canonical V1, untrusted wrapped, or sentinel [0_u8] bytes without copying, decoding, or consuming self.
/// Arrange: valid lock/service commands and authorization from try_new, untrusted wrapped command and authorization bytes, a custom-wrapped authorization, and empty/over-ceiling untrusted authorization wrappers.
/// Act: call encoded_bytes() on every product and confirm non-consuming decode_receipt still succeeds on the valid authorization.
/// Assert: try_new products expose canonical V1 frames of declared length, wrapped products expose exact raw bytes, and empty/over-ceiling authorization wrappers expose &[0_u8].
#[test]
fn encoded_bytes_borrows_canonical_wrapped_and_sentinel_slices_without_consuming() {
    // Arrange
    let lock_view = LifecycleCommandView::SingleInstanceLock(build_lifecycle_lock_command_view(
        LifecycleLockCommandViewOverrides::default(),
    ));
    let lock_form = lock_view.form_descriptor();
    let lock_prod =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            view: Some(lock_view),
            ..Default::default()
        });

    let auth_view =
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default());
    let auth_form = auth_view.form_descriptor();
    let auth_prod = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(auth_view.clone()),
            ..Default::default()
        },
    );

    let custom_cmd_bytes = vec![0xDE_u8, 0xAD_u8, 0xBE_u8, 0xEF_u8];
    let wrapped_cmd = wrap_untrusted_lifecycle_command_bytes(lock_form, custom_cmd_bytes.clone());

    let custom_auth_bytes = vec![0xCA_u8, 0xFE_u8, 0xBA_u8, 0xBE_u8];
    let wrapped_auth = wrap_untrusted_single_use_lifecycle_authorization_bytes(
        auth_form,
        custom_auth_bytes.clone(),
    );
    let custom_form_auth =
        try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
            auth_form,
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: custom_auth_bytes.len(),
                },
            },
            &custom_auth_bytes,
        )
        .expect("custom-form authorization must wrap");

    let empty_auth = wrap_untrusted_single_use_lifecycle_authorization_bytes(auth_form, Vec::new());
    let over_max_auth = wrap_untrusted_single_use_lifecycle_authorization_bytes(
        auth_form,
        vec![0x77_u8; MAX_SINGLE_USE_BYTE_LENGTH + 1],
    );

    // Act
    let lock_bytes = lock_prod.encoded_bytes();
    let auth_bytes = auth_prod.encoded_bytes();
    let auth_decoded_after_borrow =
        auth_prod.decode_receipt(build_lifecycle_authorization_receipt_params(
            LifecycleAuthorizationReceiptParamsOverrides {
                accepted_form: Some(auth_form),
                expected_command: Some(None),
            },
        ));
    let wrapped_cmd_bytes = wrapped_cmd.encoded_bytes();
    let wrapped_auth_bytes = wrapped_auth.encoded_bytes();
    let custom_form_auth_bytes = custom_form_auth.encoded_bytes();
    let empty_auth_bytes = empty_auth.encoded_bytes();
    let over_max_auth_bytes = over_max_auth.encoded_bytes();

    // Assert
    assert_eq!(lock_bytes.len(), lock_form.encoded_byte_length());
    assert_eq!(lock_bytes[0], LifecycleEncodingVersion::V1.wire_code());
    assert_eq!(auth_bytes.len(), auth_form.encoded_byte_length());
    assert_eq!(auth_bytes[0], LifecycleEncodingVersion::V1.wire_code());
    assert_eq!(auth_decoded_after_borrow, Ok(auth_view));
    assert_eq!(wrapped_cmd_bytes, custom_cmd_bytes.as_slice());
    assert_eq!(wrapped_auth_bytes, custom_auth_bytes.as_slice());
    assert_eq!(custom_form_auth_bytes, custom_auth_bytes.as_slice());
    assert_eq!(empty_auth_bytes, &[0_u8]);
    assert_eq!(over_max_auth_bytes, &[0_u8]);
} // encoded_bytes_borrows_canonical_wrapped_and_sentinel_slices_without_consuming

/// Covers: SI-06@v2, IC-03@v2, BRANCH-TEST-SUPPORT-TRY-WRAP-SINGLE-USE-FORM-REFUSAL
/// Contract: try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form refuses invalid SecretWrapper lengths on secret-backed descriptors and out-of-range or mismatched lengths on PublicUnscoped descriptors.
/// Arrange: Unscoped, AssetScoped, and EntitlementScoped descriptors with mismatched/zero lengths, and PublicUnscoped descriptors with zero, over-ceiling, and mismatched declared_byte_length.
/// Act: call try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form on each invalid combination.
/// Assert: returns exact LifecycleDeclarationError::SecretWrapper or LifecycleDeclarationError::SingleUseWrapper errors.
#[test]
fn try_wrap_authorization_with_single_use_form_refuses_secret_and_public_wrapper_errors() {
    // Arrange
    let auth_form =
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default())
            .form_descriptor();
    let unscoped_bad_len = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 8,
        },
    };
    let asset_scoped_zero = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 0,
        },
    };
    let entitlement_scoped_bad_len = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 12,
        },
    };
    let public_zero = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 0,
    };
    let public_over_max = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH + 1,
    };
    let public_mismatch = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 10,
    };

    // Act
    let err_unscoped = try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
        auth_form,
        unscoped_bad_len,
        &[1_u8, 2_u8, 3_u8],
    );
    let err_asset = try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
        auth_form,
        asset_scoped_zero,
        &[],
    );
    let err_entitlement =
        try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
            auth_form,
            entitlement_scoped_bad_len,
            &[9_u8; 4],
        );
    let err_pub_zero = try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
        auth_form,
        public_zero,
        &[],
    );
    let err_pub_over = try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
        auth_form,
        public_over_max,
        &[0xAA_u8; 4],
    );
    let err_pub_mismatch =
        try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
            auth_form,
            public_mismatch,
            &[0xBB_u8; 4],
        );

    // Assert
    assert_eq!(
        err_unscoped,
        Err(LifecycleDeclarationError::SecretWrapper(
            SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 8,
                actual_byte_length: 3,
            }
        ))
    );
    assert_eq!(
        err_asset,
        Err(LifecycleDeclarationError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength
        ))
    );
    assert_eq!(
        err_entitlement,
        Err(LifecycleDeclarationError::SecretWrapper(
            SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 12,
                actual_byte_length: 4,
            }
        ))
    );
    assert_eq!(
        err_pub_zero,
        Err(LifecycleDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::ZeroDeclaredByteLength
        ))
    );
    assert_eq!(
        err_pub_over,
        Err(LifecycleDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH + 1,
                max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(
        err_pub_mismatch,
        Err(LifecycleDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::ByteLengthMismatch {
                declared_byte_length: 10,
                actual_byte_length: 4,
            }
        ))
    );
} // try_wrap_authorization_with_single_use_form_refuses_secret_and_public_wrapper_errors

/// Covers: SI-06@v2, IC-03@v2, BRANCH-TEST-SUPPORT-TRY-WRAP-SINGLE-USE-FORM-VALID
/// Contract: try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form wraps arbitrary bytes across all four SingleUseFormDescriptor variants without decoding the frame.
/// Arrange: valid authorization form descriptor, raw non-V1 bytes, and matching Unscoped, AssetScoped, EntitlementScoped, and PublicUnscoped SingleUseFormDescriptor values.
/// Act: wrap the raw bytes under each SingleUseFormDescriptor variant.
/// Assert: every call returns Ok with exact form_descriptor, single_use_form_descriptor, and encoded_bytes matching the inputs.
#[test]
fn try_wrap_authorization_with_single_use_form_admits_all_four_descriptor_variants() {
    // Arrange
    let auth_form =
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default())
            .form_descriptor();
    let raw = [0x99_u8, 0x01_u8, 0x02_u8, 0x03_u8, 0x04_u8, 0x05_u8];
    let cases = [
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: raw.len(),
            },
        },
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: raw.len(),
            },
        },
        SingleUseFormDescriptor::EntitlementScoped {
            secret_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: raw.len(),
            },
        },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: raw.len(),
        },
    ];

    // Act
    let wrapped: Vec<_> = cases
        .into_iter()
        .map(|single_use_form| {
            let product =
                try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
                    auth_form,
                    single_use_form,
                    &raw,
                )
                .expect("matching descriptor and raw bytes must wrap");
            (single_use_form, product)
        })
        .collect();

    // Assert
    for (expected_single_use_form, product) in wrapped {
        assert_eq!(product.form_descriptor(), auth_form);
        assert_eq!(
            product.single_use_form_descriptor(),
            expected_single_use_form
        );
        assert_eq!(product.encoded_bytes(), raw.as_slice());
    }
} // try_wrap_authorization_with_single_use_form_admits_all_four_descriptor_variants

/// Covers: SI-06@v2, IC-03@v2, BRANCH-TEST-SUPPORT-MEMORY-ONLY-AUTHORIZATION
/// Contract: build_memory_only_single_use_lifecycle_authorization_product encodes base_view into canonical V1 bytes re-wrapped under Unscoped VerificationSecret (SecretCustodyClass::MemoryOnly), which standalone decode_receipt refuses with ReceiptFormMismatch.
/// Arrange: valid EvmBytes20 and ProtocolBytes64 LifecycleAuthorizationView fixtures.
/// Act: construct both valid and memory-only authorization products and run standalone decode_receipt on the memory-only product.
/// Assert: encoded bytes match canonical V1 encoding, single_use_form_descriptor is Unscoped VerificationSecret with SecretCustodyClass::MemoryOnly, and decode_receipt returns SingleUseWrapper(ReceiptFormMismatch).
#[test]
fn build_memory_only_authorization_preserves_canonical_v1_bytes_and_triggers_receipt_mismatch() {
    // Arrange
    let evm_view =
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default());
    let proto_view = build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides {
        owner_principal: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let results: Vec<_> = [evm_view, proto_view]
        .into_iter()
        .map(|base_view| {
            let form = base_view.form_descriptor();
            let valid = build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                    view: Some(base_view.clone()),
                    ..Default::default()
                },
            );
            let memory_only =
                build_memory_only_single_use_lifecycle_authorization_product(&base_view);
            let decode_result =
                memory_only.decode_receipt(build_lifecycle_authorization_receipt_params(
                    LifecycleAuthorizationReceiptParamsOverrides {
                        accepted_form: Some(form),
                        expected_command: Some(None),
                    },
                ));
            (form, valid, memory_only, decode_result)
        })
        .collect();

    // Assert
    for (form, valid, memory_only, decode_result) in results {
        let expected_single_use_form = SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: form.encoded_byte_length(),
            },
        };
        assert_eq!(memory_only.form_descriptor(), form);
        assert_eq!(
            memory_only.single_use_form_descriptor(),
            expected_single_use_form
        );
        assert_eq!(
            memory_only.single_use_form_descriptor().custody_class(),
            Some(SecretCustodyClass::MemoryOnly)
        );
        assert_eq!(memory_only.encoded_bytes(), valid.encoded_bytes());
        assert_eq!(
            decode_result,
            Err(LifecycleDeclarationError::SingleUseWrapper(
                SingleUseWrapperError::ReceiptFormMismatch {
                    expected_form: form.single_use_form_descriptor(),
                    actual_form: expected_single_use_form,
                }
            ))
        );
    }
} // build_memory_only_authorization_preserves_canonical_v1_bytes_and_triggers_receipt_mismatch
