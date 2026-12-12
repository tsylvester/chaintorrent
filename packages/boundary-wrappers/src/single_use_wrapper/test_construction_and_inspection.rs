//! Unit tests for [`super`] construction validation, borrow-only receipt inspection, secret and custody slice exposure, and holder-grant admission.

#![allow(clippy::expect_used)]

use crate::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};

use super::interface::{
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapper, SingleUseWrapperError,
};
use super::mock::{
    ReceiptInspectionParamsOverrides, SingleUseWrapperConstructorParamsOverrides,
    build_receipt_inspection_params, build_single_use_wrapper,
    build_single_use_wrapper_constructor_params,
};

/// Covers: CR-07, BRANCH-TRY-NEW-SECRET-FORM-MISMATCH
/// Contract: SingleUseWrapper::try_new rejects mismatched secret_form descriptors (by material kind or byte length) and returns SecretFormMismatch.
/// Arrange: two SingleUseWrapperConstructorParams fixtures whose declared SingleUseFormDescriptor::secret_form disagrees with secret.form_descriptor().
/// Act: call SingleUseWrapper::try_new on both mismatched parameter structs.
/// Assert: both calls return Err(SingleUseWrapperError::SecretFormMismatch) naming the exact declared and actual SecretFormDescriptor values.
#[test]
fn try_new_rejects_secret_form_mismatch_and_drops_secret() {
    // Arrange
    let declared_kind_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 16,
    };
    let actual_kind_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let kind_mismatch_params =
        build_single_use_wrapper_constructor_params(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: declared_kind_form,
            }),
            secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(actual_kind_form),
                    secret_bytes: None,
                },
            )),
        });

    let declared_len_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let actual_len_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 16,
    };
    let len_mismatch_params =
        build_single_use_wrapper_constructor_params(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: declared_len_form,
            }),
            secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(actual_len_form),
                    secret_bytes: None,
                },
            )),
        });

    // Act
    let kind_result = SingleUseWrapper::try_new(kind_mismatch_params);
    let len_result = SingleUseWrapper::try_new(len_mismatch_params);

    // Assert
    assert_eq!(
        kind_result,
        Err(SingleUseWrapperError::SecretFormMismatch {
            declared_secret_form: declared_kind_form,
            actual_secret_form: actual_kind_form,
        })
    );
    assert_eq!(
        len_result,
        Err(SingleUseWrapperError::SecretFormMismatch {
            declared_secret_form: declared_len_form,
            actual_secret_form: actual_len_form,
        })
    );
} // try_new_rejects_secret_form_mismatch_and_drops_secret

/// Covers: CR-07, BRANCH-TRY-NEW-VALID
/// Contract: SingleUseWrapper::try_new admits matching secret_form descriptors and moves SecretWrapper into custody without reallocating its secret buffer.
/// Arrange: build a SecretWrapper with explicit 6-byte secret payload, record its slice pointer, and assemble matching SingleUseWrapperConstructorParams.
/// Act: invoke SingleUseWrapper::try_new.
/// Assert: returns Ok(SingleUseWrapper) carrying the declared SingleUseFormDescriptor, exact 6-byte slice, and identical heap buffer address.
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
    let original_ptr = secret.expose_secret_bytes().as_ptr();
    let params =
        build_single_use_wrapper_constructor_params(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            secret: Some(secret),
        });

    // Act
    let wrapper = SingleUseWrapper::try_new(params)
        .expect("matching single-use and secret form descriptors succeed");

    // Assert
    assert_eq!(wrapper.form_descriptor(), single_use_form);
    assert_eq!(
        wrapper.expose_secret_bytes(),
        &[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC]
    );
    assert!(std::ptr::eq(
        wrapper.expose_secret_bytes().as_ptr(),
        original_ptr
    ));
} // try_new_admits_matching_secret_form_without_reallocating_secret_buffer

/// Covers: CR-07, BRANCH-INSPECT-FORM-DESCRIPTOR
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
        secret: None,
    });

    // Act
    let first = wrapper.form_descriptor();
    let second = wrapper.form_descriptor();

    // Assert
    assert_eq!(first, expected_descriptor);
    assert_eq!(second, expected_descriptor);
} // form_descriptor_returns_descriptor_without_consuming_wrapper

/// Covers: CR-07, CD-08, BRANCH-INSPECT-FOR-RECEIPT-FORM-MISMATCH
/// Contract: SingleUseWrapper::inspect_for_receipt refuses mismatched accepted_form descriptors without exposing secret bytes or consuming self.
/// Arrange: an EntitlementScoped 16-byte DecryptedCredential SingleUseWrapper and two mismatched ReceiptInspectionParams (wrong scope and wrong byte length).
/// Act: invoke inspect_for_receipt with both mismatched parameters, then inspect with the matching form.
/// Assert: both mismatched calls return Err(SingleUseWrapperError::ReceiptFormMismatch) and the unconsumed wrapper still borrows cleanly for its matching form.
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
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(actual_form),
        secret: None,
    });

    // Act
    let scope_refusal = wrapper.inspect_for_receipt(build_receipt_inspection_params(
        ReceiptInspectionParamsOverrides {
            accepted_form: Some(wrong_scope_form),
        },
    ));
    let length_refusal = wrapper.inspect_for_receipt(build_receipt_inspection_params(
        ReceiptInspectionParamsOverrides {
            accepted_form: Some(wrong_length_form),
        },
    ));
    let subsequent_valid = wrapper.inspect_for_receipt(build_receipt_inspection_params(
        ReceiptInspectionParamsOverrides {
            accepted_form: Some(actual_form),
        },
    ));

    // Assert
    assert_eq!(
        scope_refusal,
        Err(SingleUseWrapperError::ReceiptFormMismatch {
            expected_form: wrong_scope_form,
            actual_form,
        })
    );
    assert_eq!(
        length_refusal,
        Err(SingleUseWrapperError::ReceiptFormMismatch {
            expected_form: wrong_length_form,
            actual_form,
        })
    );
    assert_eq!(
        subsequent_valid.map(<[u8]>::len),
        Ok(actual_form.declared_byte_length())
    );
} // inspect_for_receipt_refuses_mismatched_form_without_consuming_wrapper

/// Covers: CR-07, BRANCH-INSPECT-FOR-RECEIPT-BORROW
/// Contract: SingleUseWrapper::inspect_for_receipt borrows the private secret byte slice in place when accepted_form matches self.form_descriptor.
/// Arrange: an AssetScoped 4-byte ProtocolWitness SingleUseWrapper with explicit bytes [0x21, 0x43, 0x65, 0x87] and matching ReceiptInspectionParams.
/// Act: call inspect_for_receipt by shared reference.
/// Assert: returns Ok(&[0x21, 0x43, 0x65, 0x87]) of exact declared length 4 sharing the inner buffer pointer without copying or consuming self.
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
        secret: Some(secret),
    });
    let params = build_receipt_inspection_params(ReceiptInspectionParamsOverrides {
        accepted_form: Some(accepted_form),
    });

    // Act
    let borrowed = wrapper
        .inspect_for_receipt(params)
        .expect("matching accepted_form borrows secret slice");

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
} // inspect_for_receipt_borrows_secret_bytes_in_place_for_accepted_form

/// Covers: CR-07, BRANCH-EXPOSE-SECRET-BYTES-BORROW
/// Contract: SingleUseWrapper::expose_secret_bytes borrows the inner secret slice in place without copying or consuming self.
/// Arrange: an Unscoped 5-byte DerivedKeyMaterial SingleUseWrapper with explicit bytes [0xDE, 0xAD, 0xBE, 0xEF, 0x05].
/// Act: invoke expose_secret_bytes twice by shared reference.
/// Assert: both slices equal &[0xDE, 0xAD, 0xBE, 0xEF, 0x05], have length 5, and point to the same in-place buffer.
#[test]
fn expose_secret_bytes_borrows_inner_slice_in_place_without_consuming_wrapper() {
    // Arrange
    let secret_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 5,
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x05]),
            },
        )),
    });

    // Act
    let first_borrow = wrapper.expose_secret_bytes();
    let second_borrow = wrapper.expose_secret_bytes();

    // Assert
    assert_eq!(first_borrow, &[0xDE, 0xAD, 0xBE, 0xEF, 0x05]);
    assert_eq!(first_borrow.len(), 5);
    assert_eq!(second_borrow, &[0xDE, 0xAD, 0xBE, 0xEF, 0x05]);
    assert!(std::ptr::eq(first_borrow.as_ptr(), second_borrow.as_ptr()));
} // expose_secret_bytes_borrows_inner_slice_in_place_without_consuming_wrapper

/// Covers: CR-07, BRANCH-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY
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
        secret: None,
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

/// Covers: CR-07, BRANCH-EXPOSE-FOR-CUSTODY-ADMITTED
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
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x71, 0x72, 0x73, 0x74]),
            },
        )),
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
        secret: None,
    });

    // Act
    let admission = wrapper.admit_holder_assisted_grant();

    // Assert
    assert_eq!(admission, Ok(form_descriptor));
    assert_eq!(wrapper.form_descriptor(), form_descriptor);
} // admit_holder_assisted_grant_admits_asset_scoped_wrapper

/// Covers: CD-08, BRANCH-HOLDER-GRANT-REFUSED-NON-ASSET-SCOPE
/// Contract: SingleUseWrapper::admit_holder_assisted_grant refuses EntitlementScope and Unscoped wrappers without consuming self.
/// Arrange: one EntitlementScoped and one Unscoped DecryptedCredential SingleUseWrapper.
/// Act: call admit_holder_assisted_grant on both wrappers by shared reference.
/// Assert: EntitlementScoped returns Err(HolderAssistedGrantRefusedForScope { scope: EntitlementScope }), Unscoped returns Err(HolderAssistedGrantRefusedForScope { scope: Unscoped }), and both wrappers remain unconsumed.
#[test]
fn admit_holder_assisted_grant_refuses_entitlement_and_unscoped_wrappers() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let entitlement_form = SingleUseFormDescriptor::EntitlementScoped { secret_form };
    let unscoped_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let entitlement_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(entitlement_form),
            secret: None,
        });
    let unscoped_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(unscoped_form),
        secret: None,
    });

    // Act
    let entitlement_result = entitlement_wrapper.admit_holder_assisted_grant();
    let unscoped_result = unscoped_wrapper.admit_holder_assisted_grant();

    // Assert
    assert_eq!(
        entitlement_result,
        Err(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        })
    );
    assert_eq!(
        unscoped_result,
        Err(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        })
    );
    assert_eq!(entitlement_wrapper.form_descriptor(), entitlement_form);
    assert_eq!(unscoped_wrapper.form_descriptor(), unscoped_form);
} // admit_holder_assisted_grant_refuses_entitlement_and_unscoped_wrappers
