//! Unit tests for secret-free [`Debug`]/[`Display`], [`std::error::Error::source`], unextracted drop cleanup, and outer/constant-time wrapper equality across [`super::AtRestCipherError`] and companion types.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_observed_service_settlement, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation, AtRestCustodySubject,
    AtRestRecoverableInputOverrides, build_at_rest_recoverable_input,
};

use super::test_recovery_and_traits::DistinctBoxedMemberError;
use super::{
    AtRestCipherCause, AtRestCipherDisposition, AtRestCipherErrorConstructorErrorOverrides,
    AtRestCipherErrorConstructorParamsOverrides, AtRestCipherErrorDomain,
    AtRestCipherErrorSplitOverrides, AtRestCipherErrorValidationReason, AtRestCipherRefusalDetail,
    AtRestReceiptSlot, SampleAtRestMemberErrorOverrides, build_at_rest_cipher_error,
    build_at_rest_cipher_error_constructor_error, build_at_rest_cipher_error_constructor_params,
    build_at_rest_cipher_error_split, build_opaque_at_rest_member_source,
    build_sample_at_rest_member_error,
};

/// Covers: CR-07, BRANCH-ERROR-DEBUG-DISPLAY-SECRET-FREE-AND-DROP-ZEROIZE
/// Contract: Debug and Display across every error, cause, refusal-detail, params, constructor-error, split, validation-reason, and sample-member-error type render canonical identifier spellings and closed form descriptors with zero secret bytes, Error::source exposes expected causes, and unextracted wrappers drop cleanly.
/// Arrange: build instances carrying distinct 32-byte canary secret payloads inside SingleUseWrapper and SecretWrapper across AtRestCipherError, AtRestCipherErrorConstructorParams, AtRestCipherErrorConstructorError, and AtRestCipherErrorSplit, alongside all validation-reason and refusal-detail variants.
/// Act: format every value via Debug and Display, inspect Error::source on constructor-error, validation-reason, and sample-member-error, and drop unextracted instances.
/// Assert: rendered diagnostics include canonical identifier spellings and zero canary secret markers or byte dumps, constructor-error Error::source borrows Some(&reason), and validation-reason and sample-member-error Error::source return None.
#[test]
fn debug_and_display_render_zero_secret_bytes_and_expose_error_sources() {
    // Arrange
    let subject_canary = b"CANARY_SECRET_SINGLE_USE_SUBJECT";
    let key_canary = b"CANARY_SECRET_PAIRWISE_KEY_32BYT";
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let sample_member =
        build_sample_at_rest_member_error(SampleAtRestMemberErrorOverrides::default());
    let refusal_detail = AtRestCipherRefusalDetail::UnselectedIdentifier {
        identifier: AtRestCipherIdentifier::Aes256Gcm,
    };
    let refusal_cause = AtRestCipherCause::RefusalDetail(refusal_detail.clone());
    let params = build_at_rest_cipher_error_constructor_params(
        AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::PreEffectFailure),
            operation: Some(AtRestCipherOperation::Seal),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(Some(AtRestCustodySubject::SingleUseBuffer(
                        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                secret_form,
                            }),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(subject_canary.to_vec()),
                                },
                            ))),
                        }),
                    ))),
                    pairwise_session_key: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(key_form),
                            secret_bytes: Some(key_canary.to_vec()),
                        },
                    ))),
                },
            ))),
            ..Default::default()
        },
    );
    let err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(Some(AtRestCustodySubject::SingleUseBuffer(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(subject_canary.to_vec()),
                            },
                        ))),
                    }),
                ))),
                pairwise_session_key: Some(Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        secret_bytes: Some(key_canary.to_vec()),
                    },
                ))),
            },
        ))),
        ..Default::default()
    });
    let ctor_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(
                AtRestCipherErrorValidationReason::RecoverableInputForbiddenForDisposition {
                    disposition: AtRestCipherDisposition::SettledPostEffectFailure,
                },
            ),
            unconsumed_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(subject_canary.to_vec()),
                        }),
                    ))),
                    pairwise_session_key: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(key_form),
                            secret_bytes: Some(key_canary.to_vec()),
                        },
                    ))),
                },
            ))),
        });
    let split = build_at_rest_cipher_error_split(AtRestCipherErrorSplitOverrides {
        unconsumed_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(subject_canary.to_vec()),
                    }),
                ))),
                pairwise_session_key: Some(Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        secret_bytes: Some(key_canary.to_vec()),
                    },
                ))),
            },
        ))),
        ..Default::default()
    });
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let all_refusal_details = [
        (
            AtRestCipherRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::ErasureReceipt,
            },
            "receipt_form_refusal: slot=erasure_receipt",
        ),
        (
            refusal_detail.clone(),
            "unselected_identifier: member=aes_256_gcm",
        ),
        (
            AtRestCipherRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
            "replayed_failure: version=v1, outcome_kind=",
        ),
        (
            AtRestCipherRefusalDetail::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            AtRestCipherRefusalDetail::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];
    let validation_reasons = [
        (
            AtRestCipherErrorValidationReason::UnknownIdentifierName {
                domain: AtRestCipherErrorDomain::Disposition,
                unrecognized_name: "bad_disp".to_owned(),
            },
            "unrecognized identifier name 'bad_disp' in domain disposition",
        ),
        (
            AtRestCipherErrorValidationReason::EmptyRecoverableInput,
            "recoverable_input envelope cannot have both subject and pairwise_session_key empty",
        ),
        (
            AtRestCipherErrorValidationReason::RecoverableInputForbiddenForDisposition {
                disposition: AtRestCipherDisposition::AmbiguousInFlightFailure,
            },
            "recoverable_input is forbidden under disposition ambiguous_in_flight_failure",
        ),
        (
            AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput,
            "replayed_failure cannot carry unconsumed recoverable_input wrappers",
        ),
        (
            AtRestCipherErrorValidationReason::ReplayedFailureCarriesOutputProducts,
            "replayed_failure cannot carry committed output_products settlement envelope",
        ),
    ];

    // Act
    let combined_rendered = format!(
        "{params:?} | {err:?} | {err} | {:?} | {} | {refusal_cause:?} | {refusal_cause} | {refusal_detail:?} | {refusal_detail} | {ctor_err:?} | {ctor_err} | {split:?} | {sample_member:?} | {sample_member}",
        err.cause(),
        err.cause(),
    );
    let details_debug: Vec<String> = all_refusal_details
        .iter()
        .map(|(detail, _)| format!("{detail:?}"))
        .collect();
    let details_display: Vec<(String, &str)> = all_refusal_details
        .iter()
        .map(|(detail, expected)| (format!("{detail}"), *expected))
        .collect();
    let reasons_debug: Vec<String> = validation_reasons
        .iter()
        .map(|(reason, _)| format!("{reason:?}"))
        .collect();
    let reasons_display: Vec<(String, &str)> = validation_reasons
        .iter()
        .map(|(reason, expected)| (format!("{reason}"), *expected))
        .collect();
    let ctor_source_matches = ctor_err
        .source()
        .and_then(|src| src.downcast_ref::<AtRestCipherErrorValidationReason>())
        == Some(ctor_err.reason());
    let sample_has_no_source = sample_member.source().is_none();
    let reasons_have_no_source = validation_reasons
        .iter()
        .all(|(reason, _)| reason.source().is_none());
    drop(err);
    drop(ctor_err);

    // Assert
    assert!(combined_rendered.contains("value_refusal"));
    assert!(combined_rendered.contains("aes_256_gcm"));
    assert!(!combined_rendered.contains("CANARY_SECRET"));
    assert!(!combined_rendered.contains("67, 65, 78, 65"));
    assert!(details_debug.iter().all(|text| !text.is_empty()));
    for (display_text, expected_spelling) in &details_display {
        assert!(display_text.contains(expected_spelling), "{display_text}");
    }
    assert!(reasons_debug.iter().all(|text| !text.is_empty()));
    for (display_text, expected_spelling) in &reasons_display {
        assert_eq!(display_text.as_str(), *expected_spelling);
    }
    assert!(ctor_source_matches);
    assert!(sample_has_no_source);
    assert!(reasons_have_no_source);
} // debug_and_display_render_zero_secret_bytes_and_expose_error_sources

/// Covers: CR-07, BRANCH-ERROR-OUTER-EQ-MATCH
/// Contract: PartialEq::eq and subtle::ConstantTimeEq::ct_eq match equal AtRestCipherCause, AtRestCipherError, AtRestCipherErrorConstructorError, and AtRestCipherErrorSplit values with equal outer fields and equal wrapper bytes even when opaque boxed MemberSource instances differ dynamically.
/// Arrange: pairs of AtRestCipherCause, AtRestCipherError, AtRestCipherErrorConstructorError, and AtRestCipherErrorSplit carrying distinct boxed member error types under Aes256Gcm and identical secret wrapper payloads.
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
    let left_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        cause: Some(AtRestCipherCause::MemberSource {
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: build_opaque_at_rest_member_source(SampleAtRestMemberErrorOverrides::default()),
        }),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x7E_u8; AT_REST_AES_256_KEY_BYTES]),
                    }),
                ))),
                pairwise_session_key: Some(None),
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
                subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x7E_u8; AT_REST_AES_256_KEY_BYTES]),
                    }),
                ))),
                pairwise_session_key: Some(None),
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
    assert_eq!(left_err, right_err);
    assert_eq!(left_ctor_err, right_ctor_err);
    assert!(bool::from(ct_choice));
    assert_eq!(left_split, right_split);
} // outer_and_constant_time_wrapper_equality_matches_equal_errors_regardless_of_opaque_source

/// Covers: CR-07, BRANCH-ERROR-OUTER-EQ-MISMATCH
/// Contract: PartialEq::eq and subtle::ConstantTimeEq::ct_eq return false whenever outer fields, cause arms, refusal details, validation reasons, recoverable-input presence, or test-configuration secret wrapper byte contents differ.
/// Arrange: base AtRestCipherCause, AtRestCipherError, AtRestCipherErrorConstructorError, and AtRestCipherErrorSplit values paired with counterparts differing in cause arm, disposition, operation, refusal detail, reason, or single-byte secret wrapper payload.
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
    let base_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x11_u8; AT_REST_AES_256_KEY_BYTES]),
                    }),
                ))),
                pairwise_session_key: Some(None),
            },
        ))),
        ..Default::default()
    });
    let diff_secret_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x22_u8; AT_REST_AES_256_KEY_BYTES]),
                    }),
                ))),
                pairwise_session_key: Some(None),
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
    let base_ctor_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(AtRestCipherErrorValidationReason::ReplayedFailureCarriesOutputProducts),
            unconsumed_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x33_u8; AT_REST_AES_256_KEY_BYTES]),
                        }),
                    ))),
                    pairwise_session_key: Some(None),
                },
            ))),
        });
    let diff_secret_ctor_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(AtRestCipherErrorValidationReason::ReplayedFailureCarriesOutputProducts),
            unconsumed_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x44_u8; AT_REST_AES_256_KEY_BYTES]),
                        }),
                    ))),
                    pairwise_session_key: Some(None),
                },
            ))),
        });
    let diff_reason_ctor_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(
                AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput,
            ),
            unconsumed_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(Some(AtRestCustodySubject::SecretBuffer(
                        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x33_u8; AT_REST_AES_256_KEY_BYTES]),
                        }),
                    ))),
                    pairwise_session_key: Some(None),
                },
            ))),
        });
    let no_input_ctor_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(AtRestCipherErrorValidationReason::ReplayedFailureCarriesOutputProducts),
            unconsumed_input: Some(None),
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
    let presence_mismatch_choice = base_ctor_err.ct_eq(&no_input_ctor_err);

    // Assert
    assert_ne!(member_cause, refusal_cause_a);
    assert_ne!(refusal_cause_a, refusal_cause_b);
    assert_ne!(base_err, diff_secret_err);
    assert_ne!(base_err, no_input_base_err);
    assert_ne!(no_input_base_err, diff_cause_err);
    assert_ne!(no_input_base_err, diff_disposition_err);
    assert_ne!(diff_disposition_err, diff_operation_err);
    assert_ne!(base_ctor_err, diff_secret_ctor_err);
    assert_ne!(base_ctor_err, diff_reason_ctor_err);
    assert_ne!(base_ctor_err, no_input_ctor_err);
    assert!(!bool::from(secret_mismatch_choice));
    assert!(!bool::from(reason_mismatch_choice));
    assert!(!bool::from(presence_mismatch_choice));
    assert_ne!(split_with_input, split_diff_error);
    assert_ne!(split_with_input, split_without_input);
} // outer_and_constant_time_wrapper_equality_detects_field_and_secret_content_mismatches
