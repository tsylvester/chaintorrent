//! Unit tests for secret-free [`Debug`]/[`Display`], [`std::error::Error::source`], and unextracted drop cleanup across [`super::AtRestCipherError`] and companion types.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation, AtRestCustodySubject,
    AtRestRecoverableInputOverrides, build_at_rest_recoverable_input,
};

use super::{
    AtRestCipherCause, AtRestCipherDisposition, AtRestCipherErrorConstructorErrorOverrides,
    AtRestCipherErrorConstructorParamsOverrides, AtRestCipherErrorDomain,
    AtRestCipherErrorNewParamsOverrides, AtRestCipherErrorSplitOverrides,
    AtRestCipherErrorValidationReason, AtRestCipherRefusalDetail, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition, AtRestReceiptSlot,
    SampleAtRestMemberErrorOverrides, build_at_rest_cipher_error,
    build_at_rest_cipher_error_constructor_error, build_at_rest_cipher_error_constructor_params,
    build_at_rest_cipher_error_new_params, build_at_rest_cipher_error_split,
    build_sample_at_rest_member_error,
};

/// Covers: CR-07@v2, BRANCH-ERROR-DEBUG-DISPLAY-SECRET-FREE-AND-DROP-ZEROIZE@v2
/// Contract: Debug and Display across every error, cause, refusal-detail, live-refusal-detail, typed-failure, new-params, constructor-params, constructor-error, split, validation-reason, and sample-member-error type render canonical identifier spellings and closed 3-arm form descriptors with zero secret bytes, Error::source exposes expected causes, and unextracted wrappers drop cleanly.
/// Arrange: build instances carrying distinct 32-byte canary secret payloads inside SingleUseWrapper and SecretWrapper across AtRestCipherError, AtRestCipherTypedFailure, AtRestCipherErrorNewParams, AtRestCipherErrorConstructorParams, AtRestCipherErrorConstructorError, and AtRestCipherErrorSplit, alongside all validation-reason, live-refusal-detail, and refusal-detail variants.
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
    let live_detail = AtRestLiveRefusalDetail::ReceiptFormRefusal {
        expected_slot: AtRestReceiptSlot::ClockTimestamp,
    };
    let refusal_detail = AtRestCipherRefusalDetail::UnselectedIdentifier {
        identifier: AtRestCipherIdentifier::Aes256Gcm,
    };
    let refusal_cause = AtRestCipherCause::RefusalDetail(refusal_detail.clone());
    let new_params = build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            detail: live_detail,
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SingleUseBuffer(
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
                    )),
                    pairwise_session_key: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(key_form),
                            secret_bytes: Some(key_canary.to_vec()),
                        },
                    )),
                    ..Default::default()
                },
            )),
        }),
    });
    let params = build_at_rest_cipher_error_constructor_params(
        AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::PreEffectFailure),
            operation: Some(AtRestCipherOperation::Seal),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SingleUseBuffer(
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
                    )),
                    pairwise_session_key: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(key_form),
                            secret_bytes: Some(key_canary.to_vec()),
                        },
                    )),
                    ..Default::default()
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
                subject: Some(AtRestCustodySubject::SingleUseBuffer(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(subject_canary.to_vec()),
                            },
                        ))),
                    }),
                )),
                pairwise_session_key: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        secret_bytes: Some(key_canary.to_vec()),
                    },
                )),
                ..Default::default()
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
            unconsumed_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SingleUseBuffer(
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
                    )),
                    pairwise_session_key: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(key_form),
                            secret_bytes: Some(key_canary.to_vec()),
                        },
                    )),
                    ..Default::default()
                },
            )),
        });
    let split = build_at_rest_cipher_error_split(AtRestCipherErrorSplitOverrides {
        unconsumed_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(AtRestCustodySubject::SingleUseBuffer(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(subject_canary.to_vec()),
                            },
                        ))),
                    }),
                )),
                pairwise_session_key: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        secret_bytes: Some(key_canary.to_vec()),
                    },
                )),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let all_refusal_details = [
        (
            AtRestCipherRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::ClockTimestamp,
            },
            "receipt_form_refusal: slot=clock_timestamp",
        ),
        (
            refusal_detail.clone(),
            "unselected_identifier: member=aes_256_gcm",
        ),
        (
            AtRestCipherRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
            "replayed_failure: version=v1, fact_kind=",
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
            AtRestCipherErrorValidationReason::RecoverableInputForbiddenForDisposition {
                disposition: AtRestCipherDisposition::AmbiguousInFlightFailure,
            },
            "recoverable_input is forbidden under disposition ambiguous_in_flight_failure",
        ),
        (
            AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput,
            "replayed_failure cannot carry unconsumed recoverable_input wrappers",
        ),
    ];

    // Act
    let combined_rendered = format!(
        "{live_detail:?} | {live_detail} | {new_params:?} | {params:?} | {err:?} | {err} | {:?} | {} | {refusal_cause:?} | {refusal_cause} | {refusal_detail:?} | {refusal_detail} | {ctor_err:?} | {ctor_err} | {split:?} | {sample_member:?} | {sample_member}",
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
    drop(new_params);
    drop(err);
    drop(ctor_err);

    // Assert
    assert!(combined_rendered.contains("value_refusal"));
    assert!(combined_rendered.contains("clock_timestamp"));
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
