//! Unit tests for [`super`] form-descriptor-only `Debug` and `Display` rendering and `std::error::Error::source` chains across secret-backed and `PublicUnscoped` wrappers.

use std::collections::BTreeSet;
use std::error::Error;

use crate::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};

use super::interface::{
    MAX_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUsePayloadKind, SingleUseScope, SingleUseWrapperError,
};
use super::mock::{
    SingleUseCommitErrorOverrides, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_commit_error, build_single_use_wrapper,
};

/// Covers: CR-07@v2, FF-04, BRANCH-DEBUG-FORM-DESCRIPTOR-ONLY@v2
/// Contract: Debug on SingleUseWrapper emits struct output containing form_descriptor alone and never formats secret or public payload bytes.
/// Arrange: an AssetScoped 16-byte WrappingKey wrapper carrying "NEVER_LEAK_DEBUG" and a 16-byte PublicUnscoped wrapper carrying "NEVER_LEAK_PUB!!".
/// Act: format both wrappers via std::fmt::Debug.
/// Assert: outputs equal exact form-descriptor-only struct representations and omit "NEVER_LEAK".
#[test]
fn single_use_wrapper_debug_renders_form_descriptor_only() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"NEVER_LEAK_DEBUG".to_vec()),
            },
        ))),
    });
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 16,
            }),
            material: Some(SingleUseMaterial::Public(b"NEVER_LEAK_PUB!!".to_vec())),
        });

    // Act
    let debug_text = format!("{wrapper:?}");
    let public_debug_text = format!("{public_wrapper:?}");

    // Assert
    assert_eq!(
        debug_text,
        "SingleUseWrapper { form_descriptor: AssetScoped { secret_form: WrappingKey { declared_byte_length: 16 } } }"
    );
    assert_eq!(
        public_debug_text,
        "SingleUseWrapper { form_descriptor: PublicUnscoped { material_kind: SignedIntent, declared_byte_length: 16 } }"
    );
    assert!(!debug_text.contains("NEVER_LEAK"));
    assert!(!public_debug_text.contains("NEVER_LEAK"));
} // single_use_wrapper_debug_renders_form_descriptor_only

/// Covers: CR-07@v2, FF-04, BRANCH-DISPLAY-FORM-DESCRIPTOR-ONLY@v2
/// Contract: Display on SingleUseWrapper formats SingleUseWrapper(<form_descriptor>) and never formats secret or public payload bytes.
/// Arrange: an AssetScoped 16-byte WrappingKey wrapper carrying "NEVER_LEAK_DISP!" and a 16-byte PublicUnscoped wrapper carrying "NEVER_LEAK_PDISP".
/// Act: format both wrappers via std::fmt::Display.
/// Assert: outputs equal canonical form-descriptor-only Display summaries and omit "NEVER_LEAK".
#[test]
fn single_use_wrapper_display_renders_form_descriptor_only() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"NEVER_LEAK_DISP!".to_vec()),
            },
        ))),
    });
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: 16,
            }),
            material: Some(SingleUseMaterial::Public(b"NEVER_LEAK_PDISP".to_vec())),
        });

    // Act
    let display_text = format!("{wrapper}");
    let public_display_text = format!("{public_wrapper}");

    // Assert
    assert_eq!(
        display_text,
        "SingleUseWrapper(asset_scope:wrapping_key:custody_protected:16B)"
    );
    assert_eq!(
        public_display_text,
        "SingleUseWrapper(unscoped:public:claim_voucher:16B)"
    );
    assert!(!display_text.contains("NEVER_LEAK"));
    assert!(!public_display_text.contains("NEVER_LEAK"));
} // single_use_wrapper_display_renders_form_descriptor_only

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-WRAPPER-ERROR-DISPLAY-SECRET-FREE@v2
/// Contract: Display on every SingleUseWrapperError variant formats non-secret payload-kind spellings, form descriptors, scope spellings, length bounds, or inner SecretWrapperError messages.
/// Arrange: all nine closed SingleUseWrapperError variants.
/// Act: format each variant via std::fmt::Display.
/// Assert: each message includes its non-secret diagnostic identifiers and bounds.
#[test]
fn single_use_wrapper_error_display_renders_secret_free_diagnostics_for_all_variants() {
    // Arrange
    let payload_kind_mismatch = SingleUseWrapperError::PayloadKindMismatch {
        expected_kind: SingleUsePayloadKind::Secret,
        actual_kind: SingleUsePayloadKind::Public,
    };
    let secret_mismatch = SingleUseWrapperError::SecretFormMismatch {
        declared_secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        actual_secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        },
    };
    let zero_length = SingleUseWrapperError::ZeroDeclaredByteLength;
    let oversized_length = SingleUseWrapperError::DeclaredByteLengthExceedsMaximum {
        declared_byte_length: 8_388_609,
        max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
    };
    let byte_length_mismatch = SingleUseWrapperError::ByteLengthMismatch {
        declared_byte_length: 32,
        actual_byte_length: 12,
    };
    let receipt_mismatch = SingleUseWrapperError::ReceiptFormMismatch {
        expected_form: SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        actual_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 64,
        },
    };
    let scope_refusal = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    let context_refusal = SingleUseWrapperError::DigestContextExceedsMaximum {
        actual_byte_length: 65_536,
        max_byte_length: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
    };
    let delegated_refusal = SingleUseWrapperError::SecretWrapper(
        SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::PieceGroupKey,
        },
    );

    // Act
    let payload_kind_msg = payload_kind_mismatch.to_string();
    let secret_mismatch_msg = secret_mismatch.to_string();
    let zero_length_msg = zero_length.to_string();
    let oversized_length_msg = oversized_length.to_string();
    let byte_length_mismatch_msg = byte_length_mismatch.to_string();
    let receipt_mismatch_msg = receipt_mismatch.to_string();
    let scope_refusal_msg = scope_refusal.to_string();
    let context_refusal_msg = context_refusal.to_string();
    let delegated_refusal_msg = delegated_refusal.to_string();

    // Assert
    assert!(payload_kind_msg.contains("secret"));
    assert!(payload_kind_msg.contains("public"));
    assert!(secret_mismatch_msg.contains("holder_seed:custody_protected:32B"));
    assert!(secret_mismatch_msg.contains("wrapping_key:custody_protected:16B"));
    assert!(zero_length_msg.contains("1"));
    assert!(oversized_length_msg.contains("8388609"));
    assert!(oversized_length_msg.contains("8388608"));
    assert!(byte_length_mismatch_msg.contains("12"));
    assert!(byte_length_mismatch_msg.contains("32"));
    assert!(receipt_mismatch_msg.contains("asset_scope:decrypted_credential:memory_only:32B"));
    assert!(receipt_mismatch_msg.contains("unscoped:public:deployment_id:64B"));
    assert!(scope_refusal_msg.contains("entitlement_scope"));
    assert!(context_refusal_msg.contains("65536"));
    assert!(context_refusal_msg.contains("65535"));
    assert!(delegated_refusal_msg.contains("piece_group_key"));
} // single_use_wrapper_error_display_renders_secret_free_diagnostics_for_all_variants

/// Covers: CR-07@v2, BRANCH-WRAPPER-ERROR-SOURCE-DELEGATE
/// Contract: std::error::Error::source on SingleUseWrapperError::SecretWrapper returns Some(&SecretWrapperError).
/// Arrange: SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey).
/// Act: inspect Error::source and downcast the returned reference to SecretWrapperError.
/// Assert: source is Some and downcasts to &SecretWrapperError::EmptyDigestKey.
#[test]
fn single_use_wrapper_error_source_delegates_only_for_secret_wrapper_variant() {
    // Arrange
    let inner = SecretWrapperError::EmptyDigestKey;
    let error = SingleUseWrapperError::SecretWrapper(inner);

    // Act
    let source = error.source();
    let downcast = source.and_then(|err| err.downcast_ref::<SecretWrapperError>());

    // Assert
    assert_eq!(downcast, Some(&inner));
} // single_use_wrapper_error_source_delegates_only_for_secret_wrapper_variant

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-WRAPPER-ERROR-SOURCE-NONE@v2
/// Contract: std::error::Error::source returns None for all eight direct SingleUseWrapperError variants.
/// Arrange: all eight direct SingleUseWrapperError variants.
/// Act: inspect Error::source on all eight direct variants.
/// Assert: all eight return None.
#[test]
fn single_use_wrapper_error_source_returns_none_for_direct_variants() {
    // Arrange
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let direct_variants = [
        SingleUseWrapperError::PayloadKindMismatch {
            expected_kind: SingleUsePayloadKind::Secret,
            actual_kind: SingleUsePayloadKind::Public,
        },
        SingleUseWrapperError::SecretFormMismatch {
            declared_secret_form: secret_form,
            actual_secret_form: secret_form,
        },
        SingleUseWrapperError::ZeroDeclaredByteLength,
        SingleUseWrapperError::DeclaredByteLengthExceedsMaximum {
            declared_byte_length: 8_388_609,
            max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
        },
        SingleUseWrapperError::ByteLengthMismatch {
            declared_byte_length: 32,
            actual_byte_length: 16,
        },
        SingleUseWrapperError::ReceiptFormMismatch {
            expected_form: single_use_form,
            actual_form: single_use_form,
        },
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
        SingleUseWrapperError::DigestContextExceedsMaximum {
            actual_byte_length: 65_536,
            max_byte_length: MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
        },
    ];

    // Act
    let sources_present = direct_variants
        .iter()
        .any(|variant| variant.source().is_some());

    // Assert
    assert!(!sources_present);
} // single_use_wrapper_error_source_returns_none_for_direct_variants

/// Covers: CR-07@v2, BRANCH-COMMIT-ERROR-DEBUG-FORM-DESCRIPTOR-ONLY
/// Contract: Debug on SingleUseCommitError renders reason and unconsumed's form-descriptor-only Debug output without exposing secret bytes.
/// Arrange: a SingleUseCommitError built via build_single_use_commit_error whose unconsumed wrapper holds ASCII secret bytes "SECRET_IN_ERROR!".
/// Act: format the commit error via std::fmt::Debug.
/// Assert: output contains reason and SingleUseWrapper form_descriptor Debug fields and omits "SECRET_IN_ERROR".
#[test]
fn commit_error_debug_renders_reason_and_form_descriptor_only() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 16,
    };
    let form_descriptor = SingleUseFormDescriptor::Unscoped { secret_form };
    let commit_error = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        }),
        unconsumed: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"SECRET_IN_ERROR!".to_vec()),
                    },
                ))),
            },
        )),
    });

    // Act
    let debug_text = format!("{commit_error:?}");

    // Assert
    assert_eq!(
        debug_text,
        "SingleUseCommitError { reason: HolderAssistedGrantRefusedForScope { scope: Unscoped }, unconsumed: SingleUseWrapper { form_descriptor: Unscoped { secret_form: DecryptedCredential { declared_byte_length: 16 } } } }"
    );
    assert!(!debug_text.contains("SECRET_IN_ERROR"));
} // commit_error_debug_renders_reason_and_form_descriptor_only

/// Covers: CR-07@v2, BRANCH-COMMIT-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display on SingleUseCommitError renders reason and unconsumed.form_descriptor() without exposing secret bytes.
/// Arrange: a SingleUseCommitError built via build_single_use_commit_error whose unconsumed wrapper holds ASCII secret bytes "SECRET_IN_DISP!!".
/// Act: format the commit error via std::fmt::Display.
/// Assert: output contains the canonical form descriptor Display summary and refusal reason text while omitting "SECRET_IN_DISP".
#[test]
fn commit_error_display_renders_secret_free_reason_and_form_descriptor() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 16,
    };
    let form_descriptor = SingleUseFormDescriptor::EntitlementScoped { secret_form };
    let commit_error = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        }),
        unconsumed: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"SECRET_IN_DISP!!".to_vec()),
                    },
                ))),
            },
        )),
    });

    // Act
    let display_text = format!("{commit_error}");

    // Assert
    assert!(display_text.contains("entitlement_scope:decrypted_credential:memory_only:16B"));
    assert!(display_text.contains("entitlement_scope"));
    assert!(!display_text.contains("SECRET_IN_DISP"));
} // commit_error_display_renders_secret_free_reason_and_form_descriptor

/// Covers: CR-07@v2, BRANCH-COMMIT-ERROR-SOURCE
/// Contract: std::error::Error::source on SingleUseCommitError returns Some(&self.reason) without consuming self.unconsumed.
/// Arrange: a SingleUseCommitError built with explicit reason HolderAssistedGrantRefusedForScope for EntitlementScope.
/// Act: inspect Error::source and downcast the returned reference to SingleUseWrapperError.
/// Assert: downcast equals Some(&SingleUseWrapperError::HolderAssistedGrantRefusedForScope { scope: SingleUseScope::EntitlementScope }).
#[test]
fn commit_error_source_exposes_underlying_wrapper_error() {
    // Arrange
    let commit_error = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        }),
        unconsumed: None,
    });

    // Act
    let downcast = commit_error
        .source()
        .and_then(|source| source.downcast_ref::<SingleUseWrapperError>());

    // Assert
    assert_eq!(
        downcast,
        Some(&SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        })
    );
} // commit_error_source_exposes_underlying_wrapper_error

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-CLOSED-SET-ORDER
/// Contract: all parameterless single-use closed sets satisfy strictly ascending Ord and tag order across ALL, and SingleUseFormDescriptor compares deterministically in BTreeSet.
/// Arrange: ALL arrays for SingleUseScope, SingleUsePayloadKind, PublicSingleUseMaterialKind, and SingleUseCommitMode, plus out-of-order SingleUseFormDescriptor samples varying variant and byte length.
/// Act: verify Ord and tag monotonicity across ALL, collect ALL into BTreeSet, and collect SingleUseFormDescriptor samples into BTreeSet.
/// Assert: every ALL array is strictly ascending in Ord and tag, matches BTreeSet iteration order, and SingleUseFormDescriptor iterates in deterministic variant-then-parameter order.
#[test]
fn closed_sets_satisfy_canonical_ord_tag_and_btreeset_ordering() {
    // Arrange
    let descriptors = [
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 128,
        },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 64,
        },
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 32,
            },
        },
    ];

    // Act
    let scope_set: BTreeSet<SingleUseScope> = SingleUseScope::ALL.into_iter().collect();
    let payload_set: BTreeSet<SingleUsePayloadKind> =
        SingleUsePayloadKind::ALL.into_iter().collect();
    let public_kind_set: BTreeSet<PublicSingleUseMaterialKind> =
        PublicSingleUseMaterialKind::ALL.into_iter().collect();
    let commit_mode_set: BTreeSet<SingleUseCommitMode> =
        SingleUseCommitMode::ALL.into_iter().collect();
    let descriptor_set: BTreeSet<SingleUseFormDescriptor> = descriptors.into_iter().collect();

    // Assert
    assert!(SingleUseScope::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(
        SingleUseScope::ALL
            .windows(2)
            .all(|w| w[0].tag() < w[1].tag())
    );
    assert_eq!(scope_set.len(), SingleUseScope::ALL.len());
    assert!(scope_set.into_iter().eq(SingleUseScope::ALL));

    assert!(SingleUsePayloadKind::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(
        SingleUsePayloadKind::ALL
            .windows(2)
            .all(|w| w[0].tag() < w[1].tag())
    );
    assert_eq!(payload_set.len(), SingleUsePayloadKind::ALL.len());
    assert!(payload_set.into_iter().eq(SingleUsePayloadKind::ALL));

    assert!(
        PublicSingleUseMaterialKind::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(
        PublicSingleUseMaterialKind::ALL
            .windows(2)
            .all(|w| w[0].tag() < w[1].tag())
    );
    assert_eq!(
        public_kind_set.len(),
        PublicSingleUseMaterialKind::ALL.len()
    );
    assert!(
        public_kind_set
            .into_iter()
            .eq(PublicSingleUseMaterialKind::ALL)
    );

    assert!(SingleUseCommitMode::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(
        SingleUseCommitMode::ALL
            .windows(2)
            .all(|w| w[0].tag() < w[1].tag())
    );
    assert_eq!(commit_mode_set.len(), SingleUseCommitMode::ALL.len());
    assert!(commit_mode_set.into_iter().eq(SingleUseCommitMode::ALL));

    let ordered_descriptors: Vec<SingleUseFormDescriptor> = descriptor_set.into_iter().collect();
    assert_eq!(
        ordered_descriptors,
        vec![
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 32,
                },
            },
            SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 32,
                },
            },
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 64,
            },
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 128,
            },
        ]
    );
} // closed_sets_satisfy_canonical_ord_tag_and_btreeset_ordering
