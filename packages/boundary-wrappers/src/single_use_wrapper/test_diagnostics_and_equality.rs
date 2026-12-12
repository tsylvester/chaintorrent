//! Unit tests for [`super`] form-descriptor-only `Debug` and `Display` rendering, `Error::source` chains, and test-configuration constant-time equality.

use std::error::Error;

use subtle::ConstantTimeEq;

use crate::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};

use super::interface::{
    MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH, SingleUseFormDescriptor, SingleUseScope,
    SingleUseWrapperError,
};
use super::mock::{
    SingleUseCommitErrorOverrides, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_commit_error, build_single_use_wrapper,
};

/// Covers: CR-07, BRANCH-DEBUG-FORM-DESCRIPTOR-ONLY
/// Contract: Debug on SingleUseWrapper emits struct output containing form_descriptor alone and never formats secret bytes.
/// Arrange: an AssetScoped 16-byte WrappingKey SingleUseWrapper carrying ASCII payload "NEVER_LEAK_DEBUG".
/// Act: format the wrapper via std::fmt::Debug.
/// Assert: output equals the exact form-descriptor-only struct representation and omits "NEVER_LEAK".
#[test]
fn single_use_wrapper_debug_renders_form_descriptor_only() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"NEVER_LEAK_DEBUG".to_vec()),
            },
        )),
    });

    // Act
    let debug_text = format!("{wrapper:?}");

    // Assert
    assert_eq!(
        debug_text,
        "SingleUseWrapper { form_descriptor: AssetScoped { secret_form: WrappingKey { declared_byte_length: 16 } } }"
    );
    assert!(!debug_text.contains("NEVER_LEAK"));
} // single_use_wrapper_debug_renders_form_descriptor_only

/// Covers: CR-07, BRANCH-DISPLAY-FORM-DESCRIPTOR-ONLY
/// Contract: Display on SingleUseWrapper formats SingleUseWrapper(<form_descriptor>) and never formats secret bytes.
/// Arrange: an AssetScoped 16-byte WrappingKey SingleUseWrapper carrying ASCII payload "NEVER_LEAK_DISP!".
/// Act: format the wrapper via std::fmt::Display.
/// Assert: output equals "SingleUseWrapper(asset_scope:wrapping_key:custody_protected:16B)" and omits "NEVER_LEAK".
#[test]
fn single_use_wrapper_display_renders_form_descriptor_only() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"NEVER_LEAK_DISP!".to_vec()),
            },
        )),
    });

    // Act
    let display_text = format!("{wrapper}");

    // Assert
    assert_eq!(
        display_text,
        "SingleUseWrapper(asset_scope:wrapping_key:custody_protected:16B)"
    );
    assert!(!display_text.contains("NEVER_LEAK"));
} // single_use_wrapper_display_renders_form_descriptor_only

/// Covers: CR-07, CD-08, BRANCH-WRAPPER-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display on every SingleUseWrapperError variant formats non-secret form descriptors, scope spellings, length bounds, or inner SecretWrapperError messages.
/// Arrange: all five closed SingleUseWrapperError variants.
/// Act: format each variant via std::fmt::Display.
/// Assert: each message includes its non-secret diagnostic identifiers and bounds.
#[test]
fn single_use_wrapper_error_display_renders_secret_free_diagnostics_for_all_variants() {
    // Arrange
    let secret_mismatch = SingleUseWrapperError::SecretFormMismatch {
        declared_secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        actual_secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        },
    };
    let receipt_mismatch = SingleUseWrapperError::ReceiptFormMismatch {
        expected_form: SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        actual_form: SingleUseFormDescriptor::EntitlementScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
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
    let secret_mismatch_msg = secret_mismatch.to_string();
    let receipt_mismatch_msg = receipt_mismatch.to_string();
    let scope_refusal_msg = scope_refusal.to_string();
    let context_refusal_msg = context_refusal.to_string();
    let delegated_refusal_msg = delegated_refusal.to_string();

    // Assert
    assert!(secret_mismatch_msg.contains("holder_seed:custody_protected:32B"));
    assert!(secret_mismatch_msg.contains("wrapping_key:custody_protected:16B"));
    assert!(receipt_mismatch_msg.contains("asset_scope:decrypted_credential:memory_only:32B"));
    assert!(
        receipt_mismatch_msg.contains("entitlement_scope:decrypted_credential:memory_only:32B")
    );
    assert!(scope_refusal_msg.contains("entitlement_scope"));
    assert!(context_refusal_msg.contains("65536"));
    assert!(context_refusal_msg.contains("65535"));
    assert!(delegated_refusal_msg.contains("piece_group_key"));
} // single_use_wrapper_error_display_renders_secret_free_diagnostics_for_all_variants

/// Covers: CR-07, BRANCH-WRAPPER-ERROR-SOURCE-DELEGATE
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

/// Covers: CR-07, CD-08, BRANCH-WRAPPER-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source returns None for all direct SingleUseWrapperError variants.
/// Arrange: SecretFormMismatch, ReceiptFormMismatch, HolderAssistedGrantRefusedForScope, and DigestContextExceedsMaximum variants.
/// Act: inspect Error::source on all four direct variants.
/// Assert: all four return None.
#[test]
fn single_use_wrapper_error_source_returns_none_for_direct_variants() {
    // Arrange
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let direct_variants = [
        SingleUseWrapperError::SecretFormMismatch {
            declared_secret_form: secret_form,
            actual_secret_form: secret_form,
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

/// Covers: CR-07, BRANCH-COMMIT-ERROR-DEBUG-FORM-DESCRIPTOR-ONLY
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
                secret: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"SECRET_IN_ERROR!".to_vec()),
                    },
                )),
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

/// Covers: CR-07, BRANCH-COMMIT-ERROR-DISPLAY-SECRET-FREE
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
                secret: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"SECRET_IN_DISP!!".to_vec()),
                    },
                )),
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

/// Covers: CR-07, BRANCH-COMMIT-ERROR-SOURCE
/// Contract: std::error::Error::source on SingleUseCommitError returns Some(&self.reason) without consuming self.unconsumed.
/// Arrange: a SingleUseCommitError carrying HolderAssistedGrantRefusedForScope for Unscoped.
/// Act: inspect Error::source and downcast the returned reference to SingleUseWrapperError.
/// Assert: downcast equals Some(&commit_error.reason).
#[test]
fn commit_error_source_exposes_underlying_wrapper_error() {
    // Arrange
    let commit_error = build_single_use_commit_error(Default::default());

    // Act
    let downcast = commit_error
        .source()
        .and_then(|source| source.downcast_ref::<SingleUseWrapperError>());

    // Assert
    assert_eq!(downcast, Some(&commit_error.reason));
} // commit_error_source_exposes_underlying_wrapper_error

/// Covers: CR-07, CD-08, BRANCH-TEST-CT-EQ-MATCH
/// Contract: under test configuration, ConstantTimeEq::ct_eq returns Choice(1) and PartialEq::eq returns true when scope, secret form, and secret bytes match.
/// Arrange: two independently allocated AssetScoped HolderSeed SingleUseWrapper instances with identical 4-byte secret payloads.
/// Act: evaluate ct_eq and == across the two wrappers.
/// Assert: ct_eq.unwrap_u8() equals 1_u8 and left == right holds.
#[test]
fn test_ct_eq_and_eq_match_for_identical_scope_descriptor_and_secret_bytes() {
    // Arrange
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 4,
    };
    let form_descriptor = SingleUseFormDescriptor::AssetScoped { secret_form };
    let left = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
            },
        )),
    });
    let right = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
            },
        )),
    });

    // Act
    let choice = left.ct_eq(&right);
    let equals = left == right;

    // Assert
    assert_eq!(choice.unwrap_u8(), 1_u8);
    assert!(equals);
} // test_ct_eq_and_eq_match_for_identical_scope_descriptor_and_secret_bytes

/// Covers: CR-07, CD-08, BRANCH-TEST-CT-EQ-MISMATCH
/// Contract: under test configuration, ConstantTimeEq::ct_eq returns Choice(0) and PartialEq::eq returns false whenever SingleUseScope, SecretFormDescriptor, or any secret byte differs.
/// Arrange: a baseline AssetScoped 4-byte HolderSeed SingleUseWrapper alongside four counterfactual wrappers differing in scope, material kind, byte length, or final secret bit.
/// Act: evaluate ct_eq and != between baseline and each counterfactual wrapper.
/// Assert: every counterfactual comparison yields ct_eq.unwrap_u8() == 0_u8 and baseline != candidate.
#[test]
fn test_ct_eq_and_eq_mismatch_when_scope_secret_form_or_bytes_differ() {
    // Arrange
    let base_secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 4,
    };
    let baseline = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: base_secret_form,
        }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(base_secret_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
            },
        )),
    });
    let different_scope = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
            secret_form: base_secret_form,
        }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(base_secret_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
            },
        )),
    });
    let other_kind_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 4,
    };
    let different_kind = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: other_kind_form,
        }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(other_kind_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
            },
        )),
    });
    let other_len_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 5,
    };
    let different_len = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: other_len_form,
        }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(other_len_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40, 0x50]),
            },
        )),
    });
    let different_bytes = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: base_secret_form,
        }),
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(base_secret_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x41]),
            },
        )),
    });

    // Act
    let scope_choice = baseline.ct_eq(&different_scope);
    let kind_choice = baseline.ct_eq(&different_kind);
    let len_choice = baseline.ct_eq(&different_len);
    let bytes_choice = baseline.ct_eq(&different_bytes);

    // Assert
    assert_eq!(scope_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline, different_scope);
    assert_eq!(kind_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline, different_kind);
    assert_eq!(len_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline, different_len);
    assert_eq!(bytes_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline, different_bytes);
} // test_ct_eq_and_eq_mismatch_when_scope_secret_form_or_bytes_differ

/// Covers: CR-07, BRANCH-TEST-COMMIT-ERROR-EQ-MATCH
/// Contract: under test configuration, SingleUseCommitError::eq returns true when both reason and unconsumed wrapper match.
/// Arrange: two independently built default SingleUseCommitError instances.
/// Act: evaluate left == right.
/// Assert: returns true.
#[test]
fn test_commit_error_eq_matches_when_reason_and_unconsumed_match() {
    // Arrange
    let left = build_single_use_commit_error(Default::default());
    let right = build_single_use_commit_error(Default::default());

    // Act
    let matches = left == right;

    // Assert
    assert!(matches);
} // test_commit_error_eq_matches_when_reason_and_unconsumed_match

/// Covers: CR-07, BRANCH-TEST-COMMIT-ERROR-EQ-MISMATCH
/// Contract: under test configuration, SingleUseCommitError::eq returns false when either reason or unconsumed wrapper differs.
/// Arrange: a baseline default SingleUseCommitError alongside one differing in reason, one differing in unconsumed scope, and one differing in unconsumed secret bytes.
/// Act: evaluate != between baseline and each differing SingleUseCommitError.
/// Assert: all three comparisons report inequality.
#[test]
fn test_commit_error_eq_mismatches_when_reason_or_unconsumed_differs() {
    // Arrange
    let baseline = build_single_use_commit_error(Default::default());
    let different_reason = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey,
        )),
        unconsumed: None,
    });
    let entitlement_form = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };
    let different_scope = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        }),
        unconsumed: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(entitlement_form),
                secret: None,
            },
        )),
    });
    let unscoped_secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let different_bytes = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: None,
        unconsumed: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: unscoped_secret_form,
                }),
                secret: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(unscoped_secret_form),
                        secret_bytes: Some(vec![0xFF_u8; 32]),
                    },
                )),
            },
        )),
    });

    // Act
    let reason_differs = baseline != different_reason;
    let scope_differs = baseline != different_scope;
    let bytes_differs = baseline != different_bytes;

    // Assert
    assert!(reason_differs);
    assert!(scope_differs);
    assert!(bytes_differs);
} // test_commit_error_eq_mismatches_when_reason_or_unconsumed_differs
