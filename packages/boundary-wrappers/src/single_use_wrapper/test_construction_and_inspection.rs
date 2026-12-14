//! Unit tests for [`super`] borrow-only receipt inspection, secret and custody slice exposure, and holder-grant admission.

#![allow(clippy::expect_used)]

use crate::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};

use super::interface::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperError,
};
use super::mock::{
    ReceiptInspectionParamsOverrides, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_receipt_inspection_params, build_single_use_wrapper,
};

/// Covers: CR-07@v2, BRANCH-INSPECT-FORM-DESCRIPTOR
/// Contract: SingleUseWrapper::form_descriptor returns the wrapper's SingleUseFormDescriptor by shared reference without consuming self.
/// Arrange: an EntitlementScoped EphemeralPairingSecret SingleUseWrapper built via build_single_use_wrapper.
/// Act: read form_descriptor twice by shared reference.
/// Assert: both calls return the exact EntitlementScoped SingleUseFormDescriptor while the wrapper remains alive.
#[test]
fn form_descriptor_returns_descriptor_without_consuming_wrapper() {
    // Arrange
    let expected_descriptor = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 32,
        },
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(expected_descriptor),
        material: None,
    });

    // Act
    let first = wrapper.form_descriptor();
    let second = wrapper.form_descriptor();

    // Assert
    assert_eq!(first, expected_descriptor);
    assert_eq!(second, expected_descriptor);
} // form_descriptor_returns_descriptor_without_consuming_wrapper

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-INSPECT-FOR-RECEIPT-FORM-MISMATCH
/// Contract: SingleUseWrapper::inspect_for_receipt refuses mismatched accepted_form descriptors without exposing payload bytes or consuming self.
/// Arrange: an EntitlementScoped 16-byte DecryptedCredential SingleUseWrapper and a 3-row table of mismatched ReceiptInspectionParams (wrong scope, wrong length, and PublicUnscoped).
/// Act: invoke inspect_for_receipt once per mismatched row, then inspect with the matching form.
/// Assert: every mismatched row returns Err(SingleUseWrapperError::ReceiptFormMismatch) and the unconsumed wrapper still borrows cleanly for its matching form.
#[test]
fn inspect_for_receipt_refuses_mismatched_form_without_consuming_wrapper() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 16,
    };
    let actual_form = SingleUseFormDescriptor::EntitlementScoped { secret_form };
    let wrong_scope_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let wrong_length_form = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
    };
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: 16,
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(actual_form),
        material: None,
    });
    let cases = [
        (
            "BRANCH-INSPECT-FOR-RECEIPT-FORM-MISMATCH (wrong scope)",
            build_receipt_inspection_params(ReceiptInspectionParamsOverrides {
                accepted_form: Some(wrong_scope_form),
            }),
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: wrong_scope_form,
                actual_form,
            },
        ),
        (
            "BRANCH-INSPECT-FOR-RECEIPT-FORM-MISMATCH (wrong byte length)",
            build_receipt_inspection_params(ReceiptInspectionParamsOverrides {
                accepted_form: Some(wrong_length_form),
            }),
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: wrong_length_form,
                actual_form,
            },
        ),
        (
            "BRANCH-INSPECT-FOR-RECEIPT-FORM-MISMATCH (public vs secret)",
            build_receipt_inspection_params(ReceiptInspectionParamsOverrides {
                accepted_form: Some(public_form),
            }),
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: public_form,
                actual_form,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let refusal = wrapper.inspect_for_receipt(params);

        // Assert
        assert_eq!(refusal, Err(expected_error), "{case_name}");
    }

    let subsequent_valid = wrapper.inspect_for_receipt(build_receipt_inspection_params(
        ReceiptInspectionParamsOverrides {
            accepted_form: Some(actual_form),
        },
    ));
    assert_eq!(subsequent_valid.map(<[u8]>::len), Ok(16));
} // inspect_for_receipt_refuses_mismatched_form_without_consuming_wrapper

/// Covers: CR-07@v2, FF-04, BRANCH-INSPECT-FOR-RECEIPT-BORROW@v2
/// Contract: SingleUseWrapper::inspect_for_receipt borrows private secret or public payload bytes in place when accepted_form matches self.form_descriptor.
/// Arrange: an AssetScoped 4-byte ProtocolWitness wrapper and a 4-byte PublicUnscoped SignedIntent wrapper with matching ReceiptInspectionParams.
/// Act: call inspect_for_receipt by shared reference on both wrappers.
/// Assert: both return Ok borrowing their exact 4-byte slices sharing the inner buffer pointer without copying or consuming self.
#[test]
fn inspect_for_receipt_borrows_secret_bytes_in_place_for_accepted_form() {
    // Arrange
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 4,
    };
    let accepted_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x21, 0x43, 0x65, 0x87]),
    });
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(accepted_form),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 4,
    };
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(vec![0x31, 0x53, 0x75, 0x97])),
        });

    // Act
    let borrowed = wrapper
        .inspect_for_receipt(build_receipt_inspection_params(
            ReceiptInspectionParamsOverrides {
                accepted_form: Some(accepted_form),
            },
        ))
        .expect("matching accepted_form borrows secret slice");
    let borrowed_public = public_wrapper
        .inspect_for_receipt(build_receipt_inspection_params(
            ReceiptInspectionParamsOverrides {
                accepted_form: Some(public_form),
            },
        ))
        .expect("matching accepted_form borrows public slice");

    // Assert
    assert_eq!(borrowed, &[0x21, 0x43, 0x65, 0x87]);
    assert_eq!(
        borrowed.len(),
        wrapper.form_descriptor().declared_byte_length()
    );
    assert!(std::ptr::eq(
        borrowed.as_ptr(),
        wrapper.expose_secret_bytes().as_ptr()
    ));
    assert_eq!(borrowed_public, &[0x31, 0x53, 0x75, 0x97]);
    assert!(std::ptr::eq(
        borrowed_public.as_ptr(),
        public_wrapper.expose_secret_bytes().as_ptr()
    ));
} // inspect_for_receipt_borrows_secret_bytes_in_place_for_accepted_form

/// Covers: CR-07@v2, FF-04, BRANCH-EXPOSE-SECRET-BYTES-BORROW@v2
/// Contract: SingleUseWrapper::expose_secret_bytes borrows the inner secret or public byte slice in place without copying or consuming self.
/// Arrange: an Unscoped 5-byte DerivedKeyMaterial wrapper and a 4-byte PublicUnscoped ClaimVoucher wrapper.
/// Act: invoke expose_secret_bytes twice by shared reference on both wrappers.
/// Assert: slices match exact bytes, have declared lengths, and preserve pointer identity across repeated borrows.
#[test]
fn expose_secret_bytes_borrows_inner_slice_in_place_without_consuming_wrapper() {
    // Arrange
    let secret_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 5,
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x05]),
            },
        ))),
    });
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: 4,
            }),
            material: Some(SingleUseMaterial::Public(vec![0xCA, 0xFE, 0xBA, 0xBE])),
        });

    // Act
    let first_borrow = wrapper.expose_secret_bytes();
    let second_borrow = wrapper.expose_secret_bytes();
    let first_public = public_wrapper.expose_secret_bytes();
    let second_public = public_wrapper.expose_secret_bytes();

    // Assert
    assert_eq!(first_borrow, &[0xDE, 0xAD, 0xBE, 0xEF, 0x05]);
    assert_eq!(first_borrow.len(), 5);
    assert_eq!(second_borrow, &[0xDE, 0xAD, 0xBE, 0xEF, 0x05]);
    assert!(std::ptr::eq(first_borrow.as_ptr(), second_borrow.as_ptr()));
    assert_eq!(first_public, &[0xCA, 0xFE, 0xBA, 0xBE]);
    assert!(std::ptr::eq(first_public.as_ptr(), second_public.as_ptr()));
} // expose_secret_bytes_borrows_inner_slice_in_place_without_consuming_wrapper

/// Covers: CR-07@v2, BRANCH-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY@v2
/// Contract: SingleUseWrapper::expose_for_custody refuses MemoryOnly secret material and propagates MemoryOnlySecretPersistenceRefused without consuming self.
/// Arrange: an AssetScoped DecryptedCredential (MemoryOnly) SingleUseWrapper.
/// Act: invoke expose_for_custody by shared reference.
/// Assert: returns Err(SingleUseWrapperError::SecretWrapper(SecretWrapperError::MemoryOnlySecretPersistenceRefused)) for DecryptedCredential while wrapper remains unconsumed.
#[test]
fn expose_for_custody_refuses_memory_only_material_without_consuming_wrapper() {
    // Arrange
    let form_descriptor = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: None,
    });

    // Act
    let refusal = wrapper.expose_for_custody();

    // Assert
    assert_eq!(
        refusal,
        Err(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            }
        ))
    );
    assert_eq!(wrapper.form_descriptor(), form_descriptor);
} // expose_for_custody_refuses_memory_only_material_without_consuming_wrapper

/// Covers: CR-07@v2, BRANCH-EXPOSE-FOR-CUSTODY-ADMITTED@v2
/// Contract: SingleUseWrapper::expose_for_custody borrows private secret bytes in place for CustodyProtected material without consuming self.
/// Arrange: an Unscoped 4-byte PublisherDerivationSeed (CustodyProtected) SingleUseWrapper with bytes [0x71, 0x72, 0x73, 0x74].
/// Act: invoke expose_for_custody by shared reference.
/// Assert: returns Ok(&[0x71, 0x72, 0x73, 0x74]) pointing to the same buffer as expose_secret_bytes.
#[test]
fn expose_for_custody_admits_custody_protected_material_in_place() {
    // Arrange
    let secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 4,
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x71, 0x72, 0x73, 0x74]),
            },
        ))),
    });

    // Act
    let custody_bytes = wrapper
        .expose_for_custody()
        .expect("CustodyProtected single-use material admits custody exposure");

    // Assert
    assert_eq!(custody_bytes, &[0x71, 0x72, 0x73, 0x74]);
    assert!(std::ptr::eq(
        custody_bytes.as_ptr(),
        wrapper.expose_secret_bytes().as_ptr()
    ));
} // expose_for_custody_admits_custody_protected_material_in_place

/// Covers: CD-08, BRANCH-HOLDER-GRANT-ADMITTED-ASSET-SCOPE
/// Contract: SingleUseWrapper::admit_holder_assisted_grant returns Ok(self.form_descriptor()) for AssetScope without consuming self.
/// Arrange: an AssetScoped DecryptedCredential SingleUseWrapper.
/// Act: call admit_holder_assisted_grant by shared reference.
/// Assert: returns Ok carrying the wrapper's AssetScoped SingleUseFormDescriptor while wrapper remains unconsumed.
#[test]
fn admit_holder_assisted_grant_admits_asset_scoped_wrapper() {
    // Arrange
    let form_descriptor = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: None,
    });

    // Act
    let admission = wrapper.admit_holder_assisted_grant();

    // Assert
    assert_eq!(admission, Ok(form_descriptor));
    assert_eq!(wrapper.form_descriptor(), form_descriptor);
} // admit_holder_assisted_grant_admits_asset_scoped_wrapper

/// Covers: CD-08, FF-04, BRANCH-HOLDER-GRANT-REFUSED-NON-ASSET-SCOPE
/// Contract: SingleUseWrapper::admit_holder_assisted_grant refuses EntitlementScope, secret Unscoped, and PublicUnscoped wrappers without consuming self.
/// Arrange: a 3-row case table of EntitlementScoped, secret Unscoped, and PublicUnscoped SingleUseWrapper instances paired with their expected descriptors and refusal errors.
/// Act: call admit_holder_assisted_grant once per row by shared reference.
/// Assert: EntitlementScoped returns HolderAssistedGrantRefusedForScope(EntitlementScope), both unscoped wrappers return HolderAssistedGrantRefusedForScope(Unscoped), and every wrapper preserves its unconsumed form_descriptor.
#[test]
fn admit_holder_assisted_grant_refuses_entitlement_and_unscoped_wrappers() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let entitlement_form = SingleUseFormDescriptor::EntitlementScoped { secret_form };
    let unscoped_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 32,
    };
    let cases = [
        (
            "BRANCH-HOLDER-GRANT-REFUSED-NON-ASSET-SCOPE (entitlement_scope)",
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(entitlement_form),
                material: None,
            }),
            entitlement_form,
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            },
        ),
        (
            "BRANCH-HOLDER-GRANT-REFUSED-NON-ASSET-SCOPE (secret unscoped)",
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(unscoped_form),
                material: None,
            }),
            unscoped_form,
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        ),
        (
            "BRANCH-HOLDER-GRANT-REFUSED-NON-ASSET-SCOPE (public unscoped)",
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(public_form),
                material: None,
            }),
            public_form,
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        ),
    ];

    for (case_name, wrapper, expected_form, expected_error) in cases {
        // Act
        let result = wrapper.admit_holder_assisted_grant();

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
        assert_eq!(wrapper.form_descriptor(), expected_form, "{case_name}");
    }
} // admit_holder_assisted_grant_refuses_entitlement_and_unscoped_wrappers

/// Covers: FF-04, BRANCH-EXPOSE-FOR-CUSTODY-PUBLIC-ADMITTED
/// Contract: SingleUseWrapper::expose_for_custody borrows the non-secret public single-use slice in place for durable idempotency store custody without consuming self.
/// Arrange: a 4-byte PublicUnscoped PresenceConfirmationNonce wrapper with bytes [0x81, 0x82, 0x83, 0x84].
/// Act: invoke expose_for_custody by shared reference.
/// Assert: returns Ok(&[0x81, 0x82, 0x83, 0x84]) sharing pointer identity with expose_secret_bytes while leaving wrapper unconsumed.
#[test]
fn expose_for_custody_admits_public_unscoped_material_in_place() {
    // Arrange
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 4,
    };
    let wrapper = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(public_form),
        material: Some(SingleUseMaterial::Public(vec![0x81, 0x82, 0x83, 0x84])),
    });

    // Act
    let custody_bytes = wrapper
        .expose_for_custody()
        .expect("PublicUnscoped single-use material admits custody exposure");

    // Assert
    assert_eq!(custody_bytes, &[0x81, 0x82, 0x83, 0x84]);
    assert_eq!(
        custody_bytes.len(),
        wrapper.form_descriptor().declared_byte_length()
    );
    assert!(std::ptr::eq(
        custody_bytes.as_ptr(),
        wrapper.expose_secret_bytes().as_ptr()
    ));
} // expose_for_custody_admits_public_unscoped_material_in_place
