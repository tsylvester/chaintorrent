//! Unit tests for [`super`] test-configuration constant-time equality on [`super::SingleUseWrapper`] and equality on [`super::SingleUseCommitError`].

use subtle::ConstantTimeEq;

use crate::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};

use super::interface::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperError,
};
use super::mock::{
    SingleUseCommitErrorOverrides, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_commit_error, build_single_use_wrapper,
};

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-TEST-CT-EQ-MATCH@v2
/// Contract: under test configuration, ConstantTimeEq::ct_eq returns Choice(1) and PartialEq::eq returns true for matching secret wrappers and matching PublicUnscoped wrappers.
/// Arrange: two identical AssetScoped 4-byte HolderSeed wrappers and two identical 4-byte PublicUnscoped SignedIntent wrappers.
/// Act: evaluate ct_eq and == across both matching pairs.
/// Assert: both pairs yield ct_eq.unwrap_u8() == 1_u8 and left == right.
#[test]
fn test_ct_eq_and_eq_match_for_identical_secret_and_public_wrappers() {
    // Arrange
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 4,
    };
    let form_descriptor = SingleUseFormDescriptor::AssetScoped { secret_form };
    let left_secret = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
            },
        ))),
    });
    let right_secret = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
            },
        ))),
    });

    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 4,
    };
    let left_public = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(public_form),
        material: Some(SingleUseMaterial::Public(vec![0x50, 0x60, 0x70, 0x80])),
    });
    let right_public =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(vec![0x50, 0x60, 0x70, 0x80])),
        });

    // Act
    let secret_choice = left_secret.ct_eq(&right_secret);
    let secret_equals = left_secret == right_secret;
    let public_choice = left_public.ct_eq(&right_public);
    let public_equals = left_public == right_public;

    // Assert
    assert_eq!(secret_choice.unwrap_u8(), 1_u8);
    assert!(secret_equals);
    assert_eq!(public_choice.unwrap_u8(), 1_u8);
    assert!(public_equals);
} // test_ct_eq_and_eq_match_for_identical_secret_and_public_wrappers

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-TEST-CT-EQ-MISMATCH@v2
/// Contract: under test configuration, ConstantTimeEq::ct_eq returns Choice(0) and PartialEq::eq returns false whenever payload kind, scope, descriptor fields, or any payload byte differs.
/// Arrange: baseline secret and public 4-byte wrappers alongside counterfactuals differing in payload kind, scope, secret/public material kind, length, or final byte.
/// Act: evaluate ct_eq and != across every counterfactual pair.
/// Assert: every counterfactual comparison yields ct_eq.unwrap_u8() == 0_u8 and inequality.
#[test]
fn test_ct_eq_and_eq_mismatch_when_payload_kind_scope_descriptor_or_bytes_differ() {
    // Arrange
    let base_secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 4,
    };
    let baseline = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: base_secret_form,
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(base_secret_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
            },
        ))),
    });
    let different_scope = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: base_secret_form,
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(base_secret_form),
                secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
            },
        ))),
    });
    let other_kind_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 4,
    };
    let different_secret_kind =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: other_kind_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(other_kind_form),
                    secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40]),
                },
            ))),
        });
    let other_len_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 5,
    };
    let different_secret_len =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: other_len_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(other_len_form),
                    secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x40, 0x50]),
                },
            ))),
        });
    let different_secret_bytes =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: base_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(base_secret_form),
                    secret_bytes: Some(vec![0x10, 0x20, 0x30, 0x41]),
                },
            ))),
        });

    let baseline_public =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 4,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x10, 0x20, 0x30, 0x40])),
        });
    let different_public_kind =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: 4,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x10, 0x20, 0x30, 0x40])),
        });
    let different_public_len =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 5,
            }),
            material: Some(SingleUseMaterial::Public(vec![
                0x10, 0x20, 0x30, 0x40, 0x50,
            ])),
        });
    let different_public_bytes =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 4,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x10, 0x20, 0x30, 0x41])),
        });

    // Act
    let cross_kind_ab = baseline.ct_eq(&baseline_public);
    let cross_kind_ba = baseline_public.ct_eq(&baseline);
    let scope_choice = baseline.ct_eq(&different_scope);
    let secret_kind_choice = baseline.ct_eq(&different_secret_kind);
    let secret_len_choice = baseline.ct_eq(&different_secret_len);
    let secret_bytes_choice = baseline.ct_eq(&different_secret_bytes);
    let public_kind_choice = baseline_public.ct_eq(&different_public_kind);
    let public_len_choice = baseline_public.ct_eq(&different_public_len);
    let public_bytes_choice = baseline_public.ct_eq(&different_public_bytes);

    // Assert
    assert_eq!(cross_kind_ab.unwrap_u8(), 0_u8);
    assert_eq!(cross_kind_ba.unwrap_u8(), 0_u8);
    assert_ne!(baseline, baseline_public);
    assert_eq!(scope_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline, different_scope);
    assert_eq!(secret_kind_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline, different_secret_kind);
    assert_eq!(secret_len_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline, different_secret_len);
    assert_eq!(secret_bytes_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline, different_secret_bytes);
    assert_eq!(public_kind_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline_public, different_public_kind);
    assert_eq!(public_len_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline_public, different_public_len);
    assert_eq!(public_bytes_choice.unwrap_u8(), 0_u8);
    assert_ne!(baseline_public, different_public_bytes);
} // test_ct_eq_and_eq_mismatch_when_payload_kind_scope_descriptor_or_bytes_differ

/// Covers: CR-07@v2, BRANCH-TEST-COMMIT-ERROR-EQ-MATCH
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

/// Covers: CR-07@v2, FF-04, BRANCH-TEST-COMMIT-ERROR-EQ-MISMATCH
/// Contract: under test configuration, SingleUseCommitError::eq returns false when either reason or unconsumed wrapper differs.
/// Arrange: a baseline default SingleUseCommitError alongside counterfactuals differing in reason, unconsumed scope, unconsumed secret bytes, or PublicUnscoped payload.
/// Act: evaluate != between baseline and each differing SingleUseCommitError.
/// Assert: all four comparisons report inequality.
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
                material: None,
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
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(unscoped_secret_form),
                        secret_bytes: Some(vec![0xFF_u8; 32]),
                    },
                ))),
            },
        )),
    });
    let different_public = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        }),
        unconsumed: Some(build_public_single_use_wrapper(Default::default())),
    });

    // Act
    let reason_differs = baseline != different_reason;
    let scope_differs = baseline != different_scope;
    let bytes_differs = baseline != different_bytes;
    let public_differs = baseline != different_public;

    // Assert
    assert!(reason_differs);
    assert!(scope_differs);
    assert!(bytes_differs);
    assert!(public_differs);
} // test_commit_error_eq_mismatches_when_reason_or_unconsumed_differs
