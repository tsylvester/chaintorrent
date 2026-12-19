//! Unit tests for outer and test-configuration constant-time wrapper equality across [`super::AtRestCipherError`] and companion types.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation, AtRestCustodySubject,
    AtRestRecoverableInputOverrides, build_at_rest_recoverable_input,
};

use super::test_recovery_and_traits::DistinctBoxedMemberError;
use super::{
    AtRestCipherCause, AtRestCipherDisposition, AtRestCipherErrorConstructorErrorOverrides,
    AtRestCipherErrorConstructorParamsOverrides, AtRestCipherErrorNewParamsOverrides,
    AtRestCipherErrorSplitOverrides, AtRestCipherErrorValidationReason, AtRestCipherRefusalDetail,
    AtRestCipherTypedFailure, AtRestLiveRefusalDetail, AtRestPostEffectDisposition,
    AtRestPreEffectDisposition, SampleAtRestMemberErrorOverrides, build_at_rest_cipher_error,
    build_at_rest_cipher_error_constructor_error, build_at_rest_cipher_error_new_params,
    build_at_rest_cipher_error_split, build_opaque_at_rest_member_source,
};

/// Covers: CR-07@v2, BRANCH-ERROR-OUTER-EQ-MATCH@v2
/// Contract: PartialEq::eq and subtle::ConstantTimeEq::ct_eq match equal AtRestCipherCause, AtRestCipherTypedFailure, AtRestCipherErrorNewParams, AtRestCipherError, AtRestCipherErrorConstructorError, and AtRestCipherErrorSplit values with equal outer fields and equal wrapper bytes even when opaque boxed MemberSource instances differ dynamically.
/// Arrange: pairs of AtRestCipherCause, AtRestCipherErrorNewParams, AtRestCipherError, AtRestCipherErrorConstructorError, and AtRestCipherErrorSplit carrying distinct boxed member error types under Aes256Gcm and identical secret wrapper payloads.
/// Act: compare each pair via PartialEq::eq and compare constructor errors via ConstantTimeEq::ct_eq.
/// Assert: every comparison returns true and ct_eq returns Choice::from(1_u8).
#[test]
fn outer_and_constant_time_wrapper_equality_matches_equal_errors_regardless_of_opaque_source() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let left_cause = AtRestCipherCause::MemberSource {
        member_identifier: AtRestCipherIdentifier::Aes256Gcm,
        source: build_opaque_at_rest_member_source(SampleAtRestMemberErrorOverrides::default()),
    };
    let right_cause = AtRestCipherCause::MemberSource {
        member_identifier: AtRestCipherIdentifier::Aes256Gcm,
        source: Box::new(DistinctBoxedMemberError {
            label: "different_dynamic_source",
        }),
    };
    let left_new_params =
        build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides::default());
    let right_new_params =
        build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(AtRestCipherTypedFailure::PreEffectMember {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: Box::new(DistinctBoxedMemberError {
                    label: "new_params_dynamic_source",
                }),
                recoverable_input: None,
            }),
        });
    let left_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        cause: Some(AtRestCipherCause::MemberSource {
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: build_opaque_at_rest_member_source(SampleAtRestMemberErrorOverrides::default()),
        }),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x7E_u8; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                pairwise_session_key: None,
            },
        ))),
    });
    let right_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        cause: Some(AtRestCipherCause::MemberSource {
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: Box::new(DistinctBoxedMemberError {
                label: "another_dynamic_source",
            }),
        }),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x7E_u8; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                pairwise_session_key: None,
            },
        ))),
    });
    let left_ctor_err = build_at_rest_cipher_error_constructor_error(
        AtRestCipherErrorConstructorErrorOverrides::default(),
    );
    let right_ctor_err = build_at_rest_cipher_error_constructor_error(
        AtRestCipherErrorConstructorErrorOverrides::default(),
    );
    let left_split = build_at_rest_cipher_error_split(AtRestCipherErrorSplitOverrides::default());
    let right_split = build_at_rest_cipher_error_split(AtRestCipherErrorSplitOverrides::default());

    // Act
    let ct_choice = left_ctor_err.ct_eq(&right_ctor_err);

    // Assert
    assert_eq!(left_cause, right_cause);
    assert_eq!(left_new_params, right_new_params);
    assert_eq!(left_err, right_err);
    assert_eq!(left_ctor_err, right_ctor_err);
    assert!(bool::from(ct_choice));
    assert_eq!(left_split, right_split);
} // outer_and_constant_time_wrapper_equality_matches_equal_errors_regardless_of_opaque_source

/// Covers: CR-07@v2, BRANCH-ERROR-OUTER-EQ-MISMATCH@v2
/// Contract: PartialEq::eq and subtle::ConstantTimeEq::ct_eq return false whenever outer fields, cause arms, typed-failure arms, refusal details, validation reasons, recoverable-input presence/3-arm variants, or test-configuration secret wrapper byte contents differ.
/// Arrange: base AtRestCipherCause, AtRestCipherErrorNewParams, AtRestCipherError, AtRestCipherErrorConstructorError, and AtRestCipherErrorSplit values paired with counterparts differing in cause arm, typed-failure arm, disposition, operation, refusal detail, reason, recoverable-input arm, or single-byte secret wrapper payload.
/// Act: evaluate PartialEq::eq across all mismatched pairs and ConstantTimeEq::ct_eq on mismatched constructor errors.
/// Assert: every mismatched equality check returns false and ct_eq returns Choice::from(0_u8).
#[test]
fn outer_and_constant_time_wrapper_equality_detects_field_and_secret_content_mismatches() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let member_cause = AtRestCipherCause::MemberSource {
        member_identifier: AtRestCipherIdentifier::Aes256Gcm,
        source: build_opaque_at_rest_member_source(SampleAtRestMemberErrorOverrides::default()),
    };
    let refusal_cause_a =
        AtRestCipherCause::RefusalDetail(AtRestCipherRefusalDetail::LiveLeaseConflict);
    let refusal_cause_b =
        AtRestCipherCause::RefusalDetail(AtRestCipherRefusalDetail::KeyPayloadMismatch);
    let new_params_a =
        build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides::default());
    let new_params_b = build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Open),
        ..Default::default()
    });
    let new_params_diff_failure_arm =
        build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides {
            failure: Some(AtRestCipherTypedFailure::PostEffectRefusal {
                disposition: AtRestPostEffectDisposition::SettledPostEffect,
                detail: AtRestLiveRefusalDetail::LiveLeaseConflict,
            }),
            ..Default::default()
        });
    let base_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x11_u8; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                pairwise_session_key: None,
            },
        ))),
        ..Default::default()
    });
    let diff_secret_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x22_u8; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                pairwise_session_key: None,
            },
        ))),
        ..Default::default()
    });
    let no_input_base_err =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            operation: Some(AtRestCipherOperation::Seal),
            recoverable_input: Some(None),
            ..Default::default()
        });
    let diff_cause_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        cause: Some(AtRestCipherCause::RefusalDetail(
            AtRestCipherRefusalDetail::LiveLeaseConflict,
        )),
        recoverable_input: Some(None),
    });
    let diff_disposition_err =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::PreEffectFailure),
            operation: Some(AtRestCipherOperation::Seal),
            recoverable_input: Some(None),
            ..Default::default()
        });
    let diff_operation_err =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::PreEffectFailure),
            operation: Some(AtRestCipherOperation::Open),
            recoverable_input: Some(None),
            ..Default::default()
        });
    let forbidden_reason =
        AtRestCipherErrorValidationReason::RecoverableInputForbiddenForDisposition {
            disposition: AtRestCipherDisposition::SettledPostEffectFailure,
        };
    let base_ctor_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(forbidden_reason.clone()),
            unconsumed_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x33_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    pairwise_session_key: None,
                },
            )),
        });
    let diff_secret_ctor_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(forbidden_reason.clone()),
            unconsumed_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x44_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    pairwise_session_key: None,
                },
            )),
        });
    let diff_reason_ctor_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(
                AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput,
            ),
            unconsumed_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x33_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    pairwise_session_key: None,
                },
            )),
        });
    let key_only_ctor_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(forbidden_reason),
            unconsumed_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: None,
                    pairwise_session_key: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                            }),
                            secret_bytes: Some(vec![0x33_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    )),
                },
            )),
        });
    let split_with_input =
        build_at_rest_cipher_error_split(AtRestCipherErrorSplitOverrides::default());
    let split_diff_error = build_at_rest_cipher_error_split(AtRestCipherErrorSplitOverrides {
        error: Some(build_at_rest_cipher_error(
            AtRestCipherErrorConstructorParamsOverrides {
                operation: Some(AtRestCipherOperation::Open),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let split_without_input = build_at_rest_cipher_error_split(AtRestCipherErrorSplitOverrides {
        unconsumed_input: Some(None),
        ..Default::default()
    });

    // Act
    let secret_mismatch_choice = base_ctor_err.ct_eq(&diff_secret_ctor_err);
    let reason_mismatch_choice = base_ctor_err.ct_eq(&diff_reason_ctor_err);
    let arm_mismatch_choice = base_ctor_err.ct_eq(&key_only_ctor_err);

    // Assert
    assert_ne!(member_cause, refusal_cause_a);
    assert_ne!(refusal_cause_a, refusal_cause_b);
    assert_ne!(new_params_a, new_params_b);
    assert_ne!(new_params_a, new_params_diff_failure_arm);
    assert_ne!(base_err, diff_secret_err);
    assert_ne!(base_err, no_input_base_err);
    assert_ne!(no_input_base_err, diff_cause_err);
    assert_ne!(no_input_base_err, diff_disposition_err);
    assert_ne!(diff_disposition_err, diff_operation_err);
    assert_ne!(base_ctor_err, diff_secret_ctor_err);
    assert_ne!(base_ctor_err, diff_reason_ctor_err);
    assert_ne!(base_ctor_err, key_only_ctor_err);
    assert!(!bool::from(secret_mismatch_choice));
    assert!(!bool::from(reason_mismatch_choice));
    assert!(!bool::from(arm_mismatch_choice));
    assert_ne!(split_with_input, split_diff_error);
    assert_ne!(split_with_input, split_without_input);
} // outer_and_constant_time_wrapper_equality_detects_field_and_secret_content_mismatches
