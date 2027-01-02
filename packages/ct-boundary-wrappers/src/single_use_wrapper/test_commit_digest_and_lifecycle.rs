//! Unit tests for [`super`] commit consumption, pre-effect move recovery, and drop zeroization across secret-backed and `PublicUnscoped` wrappers.

#![allow(clippy::expect_used)]

use std::cell::RefCell;

use crate::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};

use super::interface::{
    PublicSingleUseMaterialKind, SingleUseCommitError, SingleUseCommitMode,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope, SingleUseWrapper,
    SingleUseWrapperError,
};
use super::mock::{
    SingleUseCommitErrorOverrides, SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_commit_error, build_single_use_commit_params, build_single_use_commit_receipt,
    build_single_use_wrapper,
};

thread_local! {
    static DROPPED_WRAPPERS: RefCell<Vec<SingleUseFormDescriptor>> = const { RefCell::new(Vec::new()) };
    static SCRUBBED_PUBLIC_SLICES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Records each [`SingleUseWrapper`] drop event during unit-test execution to verify immediate consumption drop vs unconsumed preservation.
pub(super) fn record_wrapper_drop(form_descriptor: SingleUseFormDescriptor) {
    DROPPED_WRAPPERS.with(|events| {
        events.borrow_mut().push(form_descriptor);
    });
}

/// Captures a snapshot of a scrubbed [`SingleUseMaterial::Public`] byte buffer immediately prior to deallocation.
pub(super) fn observe_scrubbed_public_slice(scrubbed: &[u8]) {
    SCRUBBED_PUBLIC_SLICES.with(|slices| {
        slices.borrow_mut().push(scrubbed.to_vec());
    });
}

fn take_dropped_wrappers() -> Vec<SingleUseFormDescriptor> {
    DROPPED_WRAPPERS.with(|events| std::mem::take(&mut *events.borrow_mut()))
}

pub(super) fn take_scrubbed_public_slices() -> Vec<Vec<u8>> {
    SCRUBBED_PUBLIC_SLICES.with(|slices| std::mem::take(&mut *slices.borrow_mut()))
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-COMMIT-DURABLE-CUSTODY-REFUSED-MEMORY-ONLY@v2, BRANCH-COMMIT-HOLDER-GRANT-REFUSED-SCOPE
/// Contract: SingleUseWrapper::commit refuses MemoryOnly material under DurableStoreCustody and refuses EntitlementScoped, secret Unscoped, and PublicUnscoped wrappers under HolderAssistedGrantEmission, preserving the unconsumed wrapper inside SingleUseCommitError without dropping it.
/// Arrange: a 4-row case table pairing MemoryOnly under DurableStoreCustody and EntitlementScoped, secret Unscoped, and PublicUnscoped wrappers under HolderAssistedGrantEmission with built SingleUseCommitParams and expected SingleUseCommitError instances.
/// Act: clear wrapper-drop observations before invoking wrapper.commit(commit_params) once per row, and read wrapper-drop observations immediately before result drops.
/// Assert: every row returns Err matching the whole expected SingleUseCommitError and records zero wrapper drops during refusal.
#[test]
fn commit_refuses_disallowed_mode_and_preserves_wrapper() {
    // Arrange
    let cases = [
        (
            "BRANCH-COMMIT-DURABLE-CUSTODY-REFUSED-MEMORY-ONLY@v2",
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: 32,
                    },
                }),
                material: None,
            }),
            build_single_use_commit_params(SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            }),
            build_single_use_commit_error(SingleUseCommitErrorOverrides {
                reason: Some(SingleUseWrapperError::SecretWrapper(
                    SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                        material_kind: SecretMaterialKind::PieceGroupKey,
                    },
                )),
                unconsumed: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                            secret_form: SecretFormDescriptor::PieceGroupKey {
                                declared_byte_length: 32,
                            },
                        }),
                        material: None,
                    },
                )),
            }),
        ),
        (
            "BRANCH-COMMIT-HOLDER-GRANT-REFUSED-SCOPE (entitlement_scope)",
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 32,
                    },
                }),
                material: None,
            }),
            build_single_use_commit_params(SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            }),
            build_single_use_commit_error(SingleUseCommitErrorOverrides {
                reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::EntitlementScope,
                }),
                unconsumed: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                            secret_form: SecretFormDescriptor::DecryptedCredential {
                                declared_byte_length: 32,
                            },
                        }),
                        material: None,
                    },
                )),
            }),
        ),
        (
            "BRANCH-COMMIT-HOLDER-GRANT-REFUSED-SCOPE (secret unscoped)",
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 32,
                    },
                }),
                material: None,
            }),
            build_single_use_commit_params(SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            }),
            build_single_use_commit_error(SingleUseCommitErrorOverrides {
                reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                }),
                unconsumed: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                            secret_form: SecretFormDescriptor::DecryptedCredential {
                                declared_byte_length: 32,
                            },
                        }),
                        material: None,
                    },
                )),
            }),
        ),
        (
            "BRANCH-COMMIT-HOLDER-GRANT-REFUSED-SCOPE (public unscoped)",
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                    declared_byte_length: 16,
                }),
                material: None,
            }),
            build_single_use_commit_params(SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            }),
            build_single_use_commit_error(SingleUseCommitErrorOverrides {
                reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                }),
                unconsumed: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                            declared_byte_length: 16,
                        }),
                        material: None,
                    },
                )),
            }),
        ),
    ];

    for (case_name, wrapper, commit_params, expected_error) in cases {
        let _ = take_dropped_wrappers();

        // Act
        let result = wrapper.commit(commit_params);
        let drops_during_refusal = take_dropped_wrappers();

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
        assert!(drops_during_refusal.is_empty(), "{case_name}");
    }
} // commit_refuses_disallowed_mode_and_preserves_wrapper

/// Covers: CR-07@v2, FF-04, BRANCH-COMMIT-DURABLE-CUSTODY-SUCCESS@v2
/// Contract: SingleUseWrapper::commit under DurableStoreCustody consumes CustodyProtected secret and PublicUnscoped wrappers, scrubbing payload buffers on drop.
/// Arrange: an Unscoped 16-byte CustodyProtected WrappingKey SingleUseWrapper, a 4-byte PublicUnscoped SignedIntent SingleUseWrapper, and expected DurableStoreCustody commit receipts for both descriptors.
/// Act: reset drop and scrub observers and commit both wrappers under DurableStoreCustody.
/// Assert: both return Ok(SingleUseCommitReceipt) carrying their explicit form descriptors and DurableStoreCustody mode, record immediate wrapper drops for both descriptors in commit order, and scrub the 4-byte public payload slice to zeros.
#[test]
fn commit_durable_store_custody_consumes_custody_protected_wrapper_and_zeroizes() {
    // Arrange
    let expected_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        },
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(expected_form),
        material: None,
    });
    let expected_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(expected_form),
        commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
    });

    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 4,
    };
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(vec![0x11, 0x22, 0x33, 0x44])),
        });
    let expected_public_receipt =
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(public_form),
            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
        });
    let _ = take_dropped_wrappers();
    let _ = take_scrubbed_public_slices();

    // Act
    let commit_params = build_single_use_commit_params(SingleUseCommitParamsOverrides {
        mode: Some(SingleUseCommitMode::DurableStoreCustody),
    });
    let result = wrapper.commit(commit_params);
    let public_result = public_wrapper.commit(commit_params);
    let drops_on_commit = take_dropped_wrappers();
    let scrubbed_public = take_scrubbed_public_slices();

    // Assert
    assert_eq!(result, Ok(expected_receipt));
    assert_eq!(public_result, Ok(expected_public_receipt));
    assert_eq!(drops_on_commit, vec![expected_form, public_form]);
    assert_eq!(scrubbed_public, vec![vec![0_u8; 4]]);
} // commit_durable_store_custody_consumes_custody_protected_wrapper_and_zeroizes

/// Covers: CD-08, BRANCH-COMMIT-HOLDER-GRANT-SUCCESS
/// Contract: SingleUseWrapper::commit under HolderAssistedGrantEmission consumes AssetScoped material (including MemoryOnly DecryptedCredential), drops the inner SecretWrapper, and returns SingleUseCommitReceipt.
/// Arrange: an AssetScoped DecryptedCredential SingleUseWrapper.
/// Act: reset drop observer and call commit with SingleUseCommitMode::HolderAssistedGrantEmission.
/// Assert: returns Ok(SingleUseCommitReceipt) for HolderAssistedGrantEmission and records immediate drop of the consumed wrapper.
#[test]
fn commit_holder_assisted_grant_consumes_asset_scoped_wrapper_and_zeroizes() {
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
    let expected_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(form_descriptor),
        commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
    });
    let _ = take_dropped_wrappers();

    // Act
    let result = wrapper.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
        },
    ));
    let drops_on_commit = take_dropped_wrappers();

    // Assert
    assert_eq!(result, Ok(expected_receipt));
    assert_eq!(drops_on_commit, vec![form_descriptor]);
} // commit_holder_assisted_grant_consumes_asset_scoped_wrapper_and_zeroizes

/// Covers: CR-07@v2, FF-04, BRANCH-COMMIT-OUTPUT-EMISSION-SUCCESS@v2
/// Contract: SingleUseWrapper::commit under OutputEmission consumes any secret or PublicUnscoped wrapper, scrubs private payload custody on drop, and returns SingleUseCommitReceipt.
/// Arrange: an EntitlementScoped MemoryOnly ProtocolWitness wrapper and a 3-byte PublicUnscoped PayloadCipherIv wrapper.
/// Act: reset drop and scrub observers and commit both wrappers with SingleUseCommitMode::OutputEmission.
/// Assert: both return Ok(SingleUseCommitReceipt) for OutputEmission, record immediate drops, and scrub the public buffer to zeros.
#[test]
fn commit_output_emission_consumes_any_wrapper_and_zeroizes() {
    // Arrange
    let form_descriptor = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 32,
        },
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: None,
    });
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: 3,
    };
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(vec![0xE1, 0xE2, 0xE3])),
        });
    let expected_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(form_descriptor),
        commit_mode: Some(SingleUseCommitMode::OutputEmission),
    });
    let expected_public_receipt =
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(public_form),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        });
    let _ = take_dropped_wrappers();
    let _ = take_scrubbed_public_slices();

    // Act
    let output_params = build_single_use_commit_params(SingleUseCommitParamsOverrides {
        mode: Some(SingleUseCommitMode::OutputEmission),
    });
    let result = wrapper.commit(output_params);
    let public_result = public_wrapper.commit(output_params);
    let drops_on_commit = take_dropped_wrappers();
    let scrubbed_public = take_scrubbed_public_slices();

    // Assert
    assert_eq!(result, Ok(expected_receipt));
    assert_eq!(public_result, Ok(expected_public_receipt));
    assert_eq!(drops_on_commit, vec![form_descriptor, public_form]);
    assert_eq!(scrubbed_public, vec![vec![0_u8; 3]]);
} // commit_output_emission_consumes_any_wrapper_and_zeroizes

/// Covers: CR-07@v2, FF-04, BRANCH-DROP-ZEROIZES-INNER-SECRET@v2
/// Contract: SingleUseWrapper implements ZeroizeOnDrop and Send + Sync + 'static, drops its inner SecretWrapper, and scrubs PublicUnscoped bytes with 0_u8 on scope exit.
/// Arrange: one Unscoped TrapdoorSetupIntermediate wrapper and one 5-byte PublicUnscoped PresenceConfirmationNonce wrapper inside a lexical scope.
/// Act: verify Send + Sync + 'static and ZeroizeOnDrop bounds, exit the lexical scope holding both wrappers, and read recorded drops and scrubbed slices.
/// Assert: std::mem::needs_drop holds, scope exit records both dropped SingleUseFormDescriptor values, and the 5-byte public slice was zeroed in place.
#[test]
fn dropping_single_use_wrapper_drops_and_zeroizes_inner_secret_wrapper() {
    // Arrange
    assert_send_sync_static::<SingleUseMaterial>();
    assert_send_sync_static::<SingleUseWrapper>();
    assert_send_sync_static::<SingleUseCommitError>();
    assert_send_sync_static::<SingleUseWrapperError>();
    assert_zeroize_on_drop::<SecretWrapper>();
    assert_zeroize_on_drop::<SingleUseWrapper>();
    let form_descriptor = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::TrapdoorSetupIntermediate {
            declared_byte_length: 32,
        },
    };
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 5,
    };
    let _ = take_dropped_wrappers();
    let _ = take_scrubbed_public_slices();

    // Act
    {
        let _scoped_wrapper =
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                material: None,
            });
        let _scoped_public =
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(public_form),
                material: Some(SingleUseMaterial::Public(vec![
                    0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
                ])),
            });
    }
    let dropped = take_dropped_wrappers();
    let scrubbed_public = take_scrubbed_public_slices();

    // Assert
    assert!(std::mem::needs_drop::<SecretWrapper>());
    assert!(std::mem::needs_drop::<SingleUseWrapper>());
    assert_eq!(dropped, vec![public_form, form_descriptor]);
    assert_eq!(scrubbed_public, vec![vec![0_u8; 5]]);
} // dropping_single_use_wrapper_drops_and_zeroizes_inner_secret_wrapper

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: SingleUseCommitError::into_unconsumed recovers the intact secret or PublicUnscoped SingleUseWrapper by move without reallocating payload bytes.
/// Arrange: an Unscoped 4-byte DecryptedCredential wrapper refusing DurableStoreCustody and a 4-byte PublicUnscoped wrapper refusing HolderAssistedGrantEmission.
/// Act: trigger both commit refusals, recover both unconsumed wrappers via into_unconsumed, check pointer preservation and equality, and commit under admitted modes.
/// Assert: both recovered wrappers preserve exact heap pointers, equal independently built wrappers, and subsequently commit cleanly.
#[test]
fn commit_error_into_unconsumed_recovers_intact_wrapper_by_move() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 4,
    };
    let form_descriptor = SingleUseFormDescriptor::Unscoped { secret_form };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x91, 0x92, 0x93, 0x94]),
            },
        ))),
    });
    let expected_recovered = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x91, 0x92, 0x93, 0x94]),
            },
        ))),
    });
    let original_ptr = wrapper.expose_secret_bytes().as_ptr();

    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 4,
    };
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(vec![0xB1, 0xB2, 0xB3, 0xB4])),
        });
    let expected_public =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(vec![0xB1, 0xB2, 0xB3, 0xB4])),
        });
    let original_public_ptr = public_wrapper.expose_secret_bytes().as_ptr();

    // Act
    let commit_error = wrapper
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect_err("MemoryOnly wrapper refuses DurableStoreCustody commit");
    let recovered = commit_error.into_unconsumed();
    let pointer_preserved = std::ptr::eq(recovered.expose_secret_bytes().as_ptr(), original_ptr);
    let matches_expected = recovered == expected_recovered;
    let final_commit = recovered.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::OutputEmission),
        },
    ));

    let public_error = public_wrapper
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("PublicUnscoped wrapper refuses HolderAssistedGrantEmission commit");
    let recovered_public = public_error.into_unconsumed();
    let public_ptr_preserved = std::ptr::eq(
        recovered_public.expose_secret_bytes().as_ptr(),
        original_public_ptr,
    );
    let public_matches = recovered_public == expected_public;
    let public_final_commit = recovered_public.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::DurableStoreCustody),
        },
    ));

    // Assert
    assert!(pointer_preserved);
    assert!(matches_expected);
    assert_eq!(
        final_commit,
        Ok(build_single_use_commit_receipt(
            SingleUseCommitReceiptOverrides {
                form_descriptor: Some(form_descriptor),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            }
        ))
    );
    assert!(public_ptr_preserved);
    assert!(public_matches);
    assert_eq!(
        public_final_commit,
        Ok(build_single_use_commit_receipt(
            SingleUseCommitReceiptOverrides {
                form_descriptor: Some(public_form),
                commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
            }
        ))
    );
} // commit_error_into_unconsumed_recovers_intact_wrapper_by_move
