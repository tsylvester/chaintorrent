//! Unit tests for [`super`] domain-separated `KMAC256` fingerprinting, commit consumption and pre-effect move recovery, and drop zeroization.

#![allow(clippy::expect_used)]

use std::cell::RefCell;

use crate::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, KeyedDigestParamsOverrides,
    MAX_DIGEST_CONTEXT_BYTE_LENGTH, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_keyed_digest,
    build_keyed_digest_params, build_secret_wrapper,
};

use super::interface::{
    MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH, SingleUseCommitError, SingleUseCommitMode,
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapper, SingleUseWrapperError,
};
use super::mock::{
    SingleUseCommitErrorOverrides, SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_commit_error,
    build_single_use_commit_params, build_single_use_commit_receipt, build_single_use_wrapper,
};

thread_local! {
    static DROPPED_WRAPPERS: RefCell<Vec<SingleUseFormDescriptor>> = const { RefCell::new(Vec::new()) };
}

/// Records each [`SingleUseWrapper`] drop event during unit-test execution to verify immediate consumption drop vs unconsumed preservation.
pub(super) fn record_wrapper_drop(form_descriptor: SingleUseFormDescriptor) {
    DROPPED_WRAPPERS.with(|events| {
        events.borrow_mut().push(form_descriptor);
    });
}

fn take_dropped_wrappers() -> Vec<SingleUseFormDescriptor> {
    DROPPED_WRAPPERS.with(|events| std::mem::take(&mut *events.borrow_mut()))
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

/// Covers: CR-07, BRANCH-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM
/// Contract: SingleUseWrapper::keyed_digest refuses context exceeding MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH (65_535) before scope framing or consuming self.
/// Arrange: a default SingleUseWrapper and KeyedDigestParams with a 65_536-byte context slice.
/// Act: invoke SingleUseWrapper::keyed_digest.
/// Assert: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH equals MAX_DIGEST_CONTEXT_BYTE_LENGTH - 1 and keyed_digest returns Err(DigestContextExceedsMaximum) while leaving the wrapper unconsumed.
#[test]
fn keyed_digest_refuses_context_exceeding_single_use_maximum() {
    // Arrange
    let wrapper = build_single_use_wrapper(Default::default());
    let expected_form = wrapper.form_descriptor();
    let oversized_context = vec![0xAB_u8; MAX_DIGEST_CONTEXT_BYTE_LENGTH];
    let params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        context: Some(&oversized_context),
        ..Default::default()
    });

    // Act
    let refusal = wrapper.keyed_digest(params);

    // Assert
    assert_eq!(
        MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
        MAX_DIGEST_CONTEXT_BYTE_LENGTH.saturating_sub(1)
    );
    assert_eq!(
        refusal,
        Err(SingleUseWrapperError::DigestContextExceedsMaximum {
            actual_byte_length: MAX_DIGEST_CONTEXT_BYTE_LENGTH,
            max_byte_length: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
        })
    );
    assert_eq!(wrapper.form_descriptor(), expected_form);
} // keyed_digest_refuses_context_exceeding_single_use_maximum

/// Covers: CR-07, BRANCH-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL
/// Contract: SingleUseWrapper::keyed_digest delegates valid-length contexts to SecretWrapper::keyed_digest and propagates digest_key and customization bound refusals unchanged.
/// Arrange: a default SingleUseWrapper alongside empty and oversized digest_key and customization KeyedDigestParams.
/// Act: invoke SingleUseWrapper::keyed_digest across all four parameter bound violations.
/// Assert: each call returns Err(SingleUseWrapperError::SecretWrapper(...)) carrying the exact SecretWrapperError variant while preserving the wrapper unconsumed.
#[test]
fn keyed_digest_propagates_secret_wrapper_key_and_customization_refusals() {
    // Arrange
    let wrapper = build_single_use_wrapper(Default::default());
    let oversized_key = vec![0x11_u8; MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1)];
    let oversized_customization =
        vec![0x22_u8; MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH.saturating_add(1)];

    // Act
    let empty_key = wrapper.keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(&[]),
        ..Default::default()
    }));
    let long_key = wrapper.keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(&oversized_key),
        ..Default::default()
    }));
    let empty_customization =
        wrapper.keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            customization: Some(&[]),
            ..Default::default()
        }));
    let long_customization =
        wrapper.keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            customization: Some(&oversized_customization),
            ..Default::default()
        }));

    // Assert
    assert_eq!(
        empty_key,
        Err(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        long_key,
        Err(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1),
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(
        empty_customization,
        Err(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::EmptyDigestCustomization
        ))
    );
    assert_eq!(
        long_customization,
        Err(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::DigestCustomizationExceedsMaximum {
                actual_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH.saturating_add(1),
                max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
            }
        ))
    );
} // keyed_digest_propagates_secret_wrapper_key_and_customization_refusals

/// Covers: CR-07, CD-08, BRANCH-KEYED-DIGEST-SUCCESS
/// Contract: SingleUseWrapper::keyed_digest prepends [scope.tag()] to params.context up to MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH and produces scope-separated 64-byte KMAC256 digests matching SecretWrapper::keyed_digest.
/// Arrange: Unscoped, AssetScoped, and EntitlementScoped wrappers sharing identical SecretFormDescriptor and secret bytes, plus a standalone SecretWrapper and a 65_535-byte maximum context.
/// Act: compute keyed_digest across all three scopes and at the 65_535-byte context boundary, and compute the reference digest on SecretWrapper with explicit [scope.tag()] prefixing.
/// Assert: AssetScoped digest equals the 64-byte reference digest, all three scopes yield pairwise distinct digests, and the 65_535-byte boundary context succeeds and matches the 65_536-byte framed SecretWrapper digest.
#[test]
fn keyed_digest_frames_scope_tag_ahead_of_context_up_to_maximum_length() {
    // Arrange
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 8,
    };
    let raw_bytes = vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    let unscoped_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(raw_bytes.clone()),
            },
        )),
    });
    let asset_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(raw_bytes.clone()),
            },
        )),
    });
    let entitlement_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped { secret_form }),
            secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(raw_bytes.clone()),
                },
            )),
        });
    let reference_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(raw_bytes),
    });

    let short_context = b"stage-idempotency-transcript";
    let params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        context: Some(short_context),
        ..Default::default()
    });
    let mut expected_framed_short = vec![SingleUseScope::AssetScope.tag()];
    expected_framed_short.extend_from_slice(short_context);

    let max_context = vec![0x3C_u8; MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH];
    let mut expected_framed_max = vec![SingleUseScope::AssetScope.tag()];
    expected_framed_max.extend_from_slice(&max_context);

    // Act
    let unscoped_digest = unscoped_wrapper
        .keyed_digest(params)
        .expect("valid unscoped keyed_digest succeeds");
    let asset_digest = asset_wrapper
        .keyed_digest(params)
        .expect("valid asset-scoped keyed_digest succeeds");
    let entitlement_digest = entitlement_wrapper
        .keyed_digest(params)
        .expect("valid entitlement-scoped keyed_digest succeeds");
    let reference_short_digest = reference_secret
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            context: Some(&expected_framed_short),
            ..Default::default()
        }))
        .expect("framed SecretWrapper reference digest succeeds");
    let boundary_digest = asset_wrapper
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            context: Some(&max_context),
            ..Default::default()
        }))
        .expect("65_535-byte context at MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH succeeds");
    let reference_max_digest = reference_secret
        .keyed_digest(build_keyed_digest_params(KeyedDigestParamsOverrides {
            context: Some(&expected_framed_max),
            ..Default::default()
        }))
        .expect("65_536-byte framed SecretWrapper digest succeeds");

    // Assert
    assert_eq!(asset_digest.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(
        asset_digest,
        build_keyed_digest(KeyedDigestOverrides {
            bytes: Some(reference_short_digest.bytes),
        })
    );
    assert_ne!(unscoped_digest, asset_digest);
    assert_ne!(asset_digest, entitlement_digest);
    assert_ne!(unscoped_digest, entitlement_digest);
    assert_eq!(boundary_digest, reference_max_digest);
} // keyed_digest_frames_scope_tag_ahead_of_context_up_to_maximum_length

/// Covers: CR-07, BRANCH-COMMIT-DURABLE-CUSTODY-REFUSED-MEMORY-ONLY
/// Contract: SingleUseWrapper::commit under DurableStoreCustody refuses MemoryOnly material and preserves the unconsumed wrapper inside SingleUseCommitError without dropping it.
/// Arrange: an AssetScoped PieceGroupKey (MemoryOnly) SingleUseWrapper and an expected SingleUseCommitError built via build_single_use_commit_error.
/// Act: reset drop observer and call commit with SingleUseCommitMode::DurableStoreCustody.
/// Assert: returns Err matching the whole expected SingleUseCommitError and zero wrapper drops occurred during refusal.
#[test]
fn commit_durable_store_custody_refuses_memory_only_and_preserves_wrapper() {
    // Arrange
    let form_descriptor = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        secret: None,
    });
    let expected_error = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
        )),
        unconsumed: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                secret: None,
            },
        )),
    });
    let _ = take_dropped_wrappers();

    // Act
    let result = wrapper.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::DurableStoreCustody),
        },
    ));
    let drops_during_refusal = take_dropped_wrappers();

    // Assert
    assert_eq!(result, Err(expected_error));
    assert!(drops_during_refusal.is_empty());
} // commit_durable_store_custody_refuses_memory_only_and_preserves_wrapper

/// Covers: CR-07, BRANCH-COMMIT-DURABLE-CUSTODY-SUCCESS
/// Contract: SingleUseWrapper::commit under DurableStoreCustody consumes CustodyProtected material, drops the inner SecretWrapper immediately, and returns SingleUseCommitReceipt.
/// Arrange: a CustodyProtected SingleUseWrapper built via build_single_use_wrapper defaults (AssetScoped IdentitySigningKey).
/// Act: reset drop observer and call commit with default DurableStoreCustody parameters.
/// Assert: returns Ok matching build_single_use_commit_receipt defaults and records immediate drop of the consumed wrapper.
#[test]
fn commit_durable_store_custody_consumes_custody_protected_wrapper_and_zeroizes() {
    // Arrange
    let wrapper = build_single_use_wrapper(Default::default());
    let expected_form = wrapper.form_descriptor();
    let expected_receipt = build_single_use_commit_receipt(Default::default());
    let _ = take_dropped_wrappers();

    // Act
    let result = wrapper.commit(build_single_use_commit_params(Default::default()));
    let drops_on_commit = take_dropped_wrappers();

    // Assert
    assert_eq!(result, Ok(expected_receipt));
    assert_eq!(drops_on_commit, vec![expected_form]);
} // commit_durable_store_custody_consumes_custody_protected_wrapper_and_zeroizes

/// Covers: CD-08, BRANCH-COMMIT-HOLDER-GRANT-REFUSED-SCOPE
/// Contract: SingleUseWrapper::commit under HolderAssistedGrantEmission refuses EntitlementScope and Unscoped wrappers and preserves each unconsumed inside SingleUseCommitError.
/// Arrange: one EntitlementScoped and one Unscoped DecryptedCredential SingleUseWrapper alongside expected SingleUseCommitError instances.
/// Act: reset drop observer and call commit with HolderAssistedGrantEmission on both wrappers.
/// Assert: both calls return Err matching the whole expected SingleUseCommitError and record zero wrapper drops during refusal.
#[test]
fn commit_holder_assisted_grant_refuses_non_asset_scopes_and_preserves_wrapper() {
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
    let expected_entitlement_error = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        }),
        unconsumed: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(entitlement_form),
                secret: None,
            },
        )),
    });
    let expected_unscoped_error = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        }),
        unconsumed: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(unscoped_form),
                secret: None,
            },
        )),
    });
    let commit_params = build_single_use_commit_params(SingleUseCommitParamsOverrides {
        mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
    });
    let _ = take_dropped_wrappers();

    // Act
    let entitlement_result = entitlement_wrapper.commit(commit_params);
    let unscoped_result = unscoped_wrapper.commit(commit_params);
    let drops_during_refusal = take_dropped_wrappers();

    // Assert
    assert_eq!(entitlement_result, Err(expected_entitlement_error));
    assert_eq!(unscoped_result, Err(expected_unscoped_error));
    assert!(drops_during_refusal.is_empty());
} // commit_holder_assisted_grant_refuses_non_asset_scopes_and_preserves_wrapper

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
        secret: None,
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

/// Covers: CR-07, BRANCH-COMMIT-OUTPUT-EMISSION-SUCCESS
/// Contract: SingleUseWrapper::commit under OutputEmission consumes any SingleUseWrapper (even MemoryOnly and EntitlementScoped), drops the inner SecretWrapper, and returns SingleUseCommitReceipt.
/// Arrange: an EntitlementScoped MemoryOnly ProtocolWitness SingleUseWrapper.
/// Act: reset drop observer and call commit with SingleUseCommitMode::OutputEmission.
/// Assert: returns Ok(SingleUseCommitReceipt) for OutputEmission and records immediate drop of the consumed wrapper.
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
        secret: None,
    });
    let expected_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(form_descriptor),
        commit_mode: Some(SingleUseCommitMode::OutputEmission),
    });
    let _ = take_dropped_wrappers();

    // Act
    let result = wrapper.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::OutputEmission),
        },
    ));
    let drops_on_commit = take_dropped_wrappers();

    // Assert
    assert_eq!(result, Ok(expected_receipt));
    assert_eq!(drops_on_commit, vec![form_descriptor]);
} // commit_output_emission_consumes_any_wrapper_and_zeroizes

/// Covers: CR-07, BRANCH-DROP-ZEROIZES-INNER-SECRET
/// Contract: SingleUseWrapper implements ZeroizeOnDrop and Send + Sync + 'static, requires drop glue, and drops its inner SecretWrapper on scope exit.
/// Arrange: an Unscoped TrapdoorSetupIntermediate SingleUseWrapper inside a lexical scope.
/// Act: verify Send + Sync + 'static and ZeroizeOnDrop bounds, exit the lexical scope holding the wrapper, and read recorded drops.
/// Assert: std::mem::needs_drop is true for SingleUseWrapper and SecretWrapper, and scope exit records the exact dropped SingleUseFormDescriptor.
#[test]
fn dropping_single_use_wrapper_drops_and_zeroizes_inner_secret_wrapper() {
    // Arrange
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
    let _ = take_dropped_wrappers();

    // Act
    {
        let _scoped_wrapper =
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                secret: None,
            });
    }
    let dropped = take_dropped_wrappers();

    // Assert
    assert!(std::mem::needs_drop::<SecretWrapper>());
    assert!(std::mem::needs_drop::<SingleUseWrapper>());
    assert_eq!(dropped, vec![form_descriptor]);
} // dropping_single_use_wrapper_drops_and_zeroizes_inner_secret_wrapper

/// Covers: CR-07, CD-08, BRANCH-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: SingleUseCommitError::into_unconsumed recovers the intact SingleUseWrapper by move without reallocating or copying secret bytes.
/// Arrange: an Unscoped 4-byte DecryptedCredential SingleUseWrapper with bytes [0x91, 0x92, 0x93, 0x94] whose slice pointer is recorded prior to a refused DurableStoreCustody commit.
/// Act: refuse commit, extract the unconsumed wrapper via into_unconsumed, inspect its pointer and equality, and commit it under OutputEmission.
/// Assert: recovered wrapper equals an independently built identical wrapper, preserves the exact heap buffer pointer, and subsequently commits under OutputEmission.
#[test]
fn commit_error_into_unconsumed_recovers_intact_wrapper_by_move() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 4,
    };
    let form_descriptor = SingleUseFormDescriptor::Unscoped { secret_form };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x91, 0x92, 0x93, 0x94]),
            },
        )),
    });
    let expected_recovered = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x91, 0x92, 0x93, 0x94]),
            },
        )),
    });
    let original_ptr = wrapper.expose_secret_bytes().as_ptr();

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
} // commit_error_into_unconsumed_recovers_intact_wrapper_by_move
