//! Unit tests for [`super::Aes256GcmAtRestError`] consuming recoverable-input extraction, split, and infallible conversion into `AtRestCipherError` (`CR-07`, `IW-05`).

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestCustodySubject,
    AtRestCustodySubjectOverrides, AtRestPlaintextFormDescriptor, AtRestRecoverableInputOverrides,
    build_at_rest_custody_subject, build_at_rest_recoverable_input,
};
use at_rest_cipher_port::error::{
    AtRestCipherDisposition, AtRestCipherErrorConstructorParamsOverrides,
    AtRestPostEffectDisposition, AtRestPreEffectDisposition, build_at_rest_cipher_error,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use entropy_port::error::{
    EntropyDisposition, EntropyErrorCause, EntropyErrorConstructorParamsOverrides,
    build_entropy_error,
};
use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;

use super::test::SyntheticEntropyMemberFault;
use super::{
    Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorNewParamsOverrides,
    Aes256GcmAtRestErrorSplitOverrides, Aes256GcmAtRestFailure, build_aes_256_gcm_at_rest_error,
    build_aes_256_gcm_at_rest_error_split,
};

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-RECOVER-PRESENT
/// Contract: when recoverable_input is present, into_unconsumed_input extracts Some(recoverable) by move, and split_unconsumed_input extracts Some(recoverable) while returning the stripped error with operation, disposition, and cause (including inner ClockError) intact.
/// Arrange: two pre-effect errors carrying distinct secret payloads, one with an inner ClockError for split_unconsumed_input and one for into_unconsumed_input.
/// Act: call split_unconsumed_input on the ClockError error and into_unconsumed_input on the second error.
/// Assert: split equals the expected Aes256GcmAtRestErrorSplit with nested ClockError preserved and recoverable_input stripped, and into_unconsumed_input returns the exact expected AtRestRecoverableInput.
#[test]
fn into_unconsumed_input_and_split_unconsumed_input_extract_present_wrappers_intact() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let clock_member = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        diagnostic_code: Some(777_u32),
    });
    let err_for_split = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            cause: Aes256GcmAtRestErrorCause::Clock(build_clock_error(
                ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::PreEffectFailure),
                    cause: Some(ClockErrorCause::from_member_error(clock_member)),
                },
            )),
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0xA1_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
    });
    let expected_split =
        build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides {
            error: Some(build_aes_256_gcm_at_rest_error(
                Aes256GcmAtRestErrorNewParamsOverrides {
                    operation: Some(AtRestCipherOperation::Seal),
                    failure: Some(Aes256GcmAtRestFailure::PreEffect {
                        disposition: AtRestPreEffectDisposition::PreEffectFailure,
                        cause: Aes256GcmAtRestErrorCause::Clock(build_clock_error(
                            ClockErrorConstructorParamsOverrides {
                                disposition: Some(ClockDisposition::PreEffectFailure),
                                cause: Some(ClockErrorCause::from_member_error(clock_member)),
                            },
                        )),
                        recoverable_input: None,
                    }),
                },
            )),
            unconsumed_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0xA1_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    ..Default::default()
                },
            ))),
        });
    let err_for_into = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Open),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            cause: Aes256GcmAtRestErrorCause::CiphertextPayloadSizeMismatch {
                expected_plaintext_bytes: 32,
                decrypted_plaintext_bytes: 16,
            },
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0xB2_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
    });
    let expected_into = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0xB2_u8; AT_REST_AES_256_KEY_BYTES]),
            },
        ))),
        ..Default::default()
    });

    // Act
    let actual_split = err_for_split.split_unconsumed_input();
    let actual_into = err_for_into.into_unconsumed_input();

    // Assert
    assert_eq!(actual_split, expected_split);
    assert!(!actual_split.error.has_recoverable_input());
    assert_eq!(
        actual_split
            .error
            .inner_clock_error()
            .and_then(|c| c.downcast_member_source::<SyntheticClockMemberError>()),
        Some(&clock_member)
    );
    assert_eq!(actual_into, Some(expected_into));
} // into_unconsumed_input_and_split_unconsumed_input_extract_present_wrappers_intact

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-RECOVER-ABSENT
/// Contract: when recoverable_input is absent (pre-effect None or post-effect), into_unconsumed_input returns None and split_unconsumed_input returns unconsumed_input: None while preserving the error unchanged.
/// Arrange: pre-effect None errors and SettledPostEffect errors.
/// Act: invoke into_unconsumed_input and split_unconsumed_input on both pre-effect None and post-effect errors.
/// Assert: into_unconsumed_input returns None and split_unconsumed_input preserves each error with unconsumed_input: None.
#[test]
fn into_unconsumed_input_and_split_unconsumed_input_preserve_error_when_absent() {
    // Arrange
    let pre_for_into =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides::default());
    let pre_for_split =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides::default());
    let expected_pre_split =
        build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides {
            error: Some(build_aes_256_gcm_at_rest_error(
                Aes256GcmAtRestErrorNewParamsOverrides::default(),
            )),
            unconsumed_input: Some(None),
        });
    let post_for_into = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Erase),
        failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
            disposition: AtRestPostEffectDisposition::SettledPostEffect,
            cause: Aes256GcmAtRestErrorCause::NonMonotonicClockSample {
                started_monotonic_millis: 400,
                observed_monotonic_millis: 399,
            },
        }),
    });
    let post_for_split = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Erase),
        failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
            disposition: AtRestPostEffectDisposition::SettledPostEffect,
            cause: Aes256GcmAtRestErrorCause::NonMonotonicClockSample {
                started_monotonic_millis: 400,
                observed_monotonic_millis: 399,
            },
        }),
    });
    let expected_post_split =
        build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides {
            error: Some(build_aes_256_gcm_at_rest_error(
                Aes256GcmAtRestErrorNewParamsOverrides {
                    operation: Some(AtRestCipherOperation::Erase),
                    failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
                        disposition: AtRestPostEffectDisposition::SettledPostEffect,
                        cause: Aes256GcmAtRestErrorCause::NonMonotonicClockSample {
                            started_monotonic_millis: 400,
                            observed_monotonic_millis: 399,
                        },
                    }),
                },
            )),
            unconsumed_input: Some(None),
        });

    // Act
    let pre_into = pre_for_into.into_unconsumed_input();
    let pre_split = pre_for_split.split_unconsumed_input();
    let post_into = post_for_into.into_unconsumed_input();
    let post_split = post_for_split.split_unconsumed_input();

    // Assert
    assert_eq!(pre_into, None);
    assert_eq!(pre_split, expected_pre_split);
    assert_eq!(post_into, None);
    assert_eq!(post_split, expected_post_split);
} // into_unconsumed_input_and_split_unconsumed_input_preserve_error_when_absent

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-INTO-FAMILY-PRE-EFFECT
/// Contract: into_family_error on a pre-effect Aes256GcmAtRestError moves any held AtRestRecoverableInput onto AtRestCipherError and boxes the stripped Aes256GcmAtRestError under AtRestCipherIdentifier::Aes256Gcm so callers recover both wrappers by move and the downcast adapter error + nested EntropyError member source by reference.
/// Arrange: one pre-effect error with Some(single-use recoverable_input) and inner EntropyError (carrying SyntheticEntropyMemberFault), and one pre-effect ValueRefusal error with recoverable_input: None.
/// Act: convert both via into_family_error(), split the first family error, and downcast both family errors to Aes256GcmAtRestError.
/// Assert: both outer AtRestCipherError values equal their expected whole outer errors under AtRestCipherIdentifier::Aes256Gcm, the first recovers its intact single-use wrapper and downcast stripped Aes256GcmAtRestError + nested EntropyError member source, and the second carries no recoverable input and downcasts to its expected adapter error.
#[test]
fn into_family_error_pre_effect_moves_recoverable_input_and_preserves_nested_downcast_chain() {
    // Arrange
    let entropy_member = SyntheticEntropyMemberFault {
        label: "os_entropy_refused",
    };
    let single_use_form = AtRestPlaintextFormDescriptor::EncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
        single_use: true,
    };
    let expected_family_split_error =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::PreEffectFailure),
            operation: Some(AtRestCipherOperation::Seal),
            recoverable_input: Some(None),
            ..Default::default()
        });
    let expected_family_without_input =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            operation: Some(AtRestCipherOperation::Open),
            recoverable_input: Some(None),
            ..Default::default()
        });
    let expected_stripped_adapter =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                cause: Aes256GcmAtRestErrorCause::Entropy(build_entropy_error(
                    EntropyErrorConstructorParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        cause: Some(EntropyErrorCause::member_source(entropy_member)),
                    },
                )),
                recoverable_input: None,
            }),
        });
    let adapter_with_input =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                cause: Aes256GcmAtRestErrorCause::Entropy(build_entropy_error(
                    EntropyErrorConstructorParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        cause: Some(EntropyErrorCause::member_source(entropy_member)),
                    },
                )),
                recoverable_input: Some(build_at_rest_recoverable_input(
                    AtRestRecoverableInputOverrides {
                        subject: Some(build_at_rest_custody_subject(
                            AtRestCustodySubjectOverrides {
                                plaintext_form: Some(single_use_form),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
        });
    let adapter_without_input =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Open),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                cause: Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 32 },
                recoverable_input: None,
            }),
        });
    let expected_without_input_adapter =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Open),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                cause: Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 32 },
                recoverable_input: None,
            }),
        });
    let expected_single_use_recoverable =
        build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
            subject: Some(build_at_rest_custody_subject(
                AtRestCustodySubjectOverrides {
                    plaintext_form: Some(single_use_form),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let family_with_input = adapter_with_input.into_family_error();
    let family_split = family_with_input.split_unconsumed_input();
    let downcast_with_input = family_split
        .error
        .downcast_member_source::<Aes256GcmAtRestError>();
    let nested_entropy_member = downcast_with_input
        .and_then(Aes256GcmAtRestError::inner_entropy_error)
        .and_then(|err| err.downcast_member_source::<SyntheticEntropyMemberFault>());
    let family_without_input = adapter_without_input.into_family_error();
    let downcast_without_input =
        family_without_input.downcast_member_source::<Aes256GcmAtRestError>();

    // Assert
    assert_eq!(family_split.error, expected_family_split_error);
    assert_eq!(downcast_with_input, Some(&expected_stripped_adapter));
    assert_eq!(nested_entropy_member, Some(&entropy_member));
    assert_eq!(
        family_split.unconsumed_input,
        Some(expected_single_use_recoverable)
    );
    assert_eq!(family_without_input, expected_family_without_input);
    assert!(!family_without_input.has_recoverable_input());
    assert_eq!(
        downcast_without_input,
        Some(&expected_without_input_adapter)
    );
} // into_family_error_pre_effect_moves_recoverable_input_and_preserves_nested_downcast_chain

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-INTO-FAMILY-POST-EFFECT
/// Contract: into_family_error on a post-effect or ambiguous Aes256GcmAtRestError boxes self unchanged under AtRestCipherIdentifier::Aes256Gcm with zero recoverable input and intact downcast recovery.
/// Arrange: one SettledPostEffect error and one AmbiguousInFlight error carrying an inner ClockError.
/// Act: convert both errors via into_family_error() and downcast both family errors to Aes256GcmAtRestError.
/// Assert: both outer AtRestCipherError values equal their expected whole post-effect outer errors with zero recoverable input, and downcast recovers each adapter error and nested ClockError member source intact.
#[test]
fn into_family_error_post_effect_boxes_error_without_recoverable_input() {
    // Arrange
    let clock_member = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        diagnostic_code: Some(612_u32),
    });
    let expected_settled_family =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::SettledPostEffectFailure),
            operation: Some(AtRestCipherOperation::Erase),
            recoverable_input: Some(None),
            ..Default::default()
        });
    let expected_ambiguous_family =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::AmbiguousInFlightFailure),
            operation: Some(AtRestCipherOperation::Erase),
            recoverable_input: Some(None),
            ..Default::default()
        });
    let settled_adapter = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Erase),
        failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
            disposition: AtRestPostEffectDisposition::SettledPostEffect,
            cause: Aes256GcmAtRestErrorCause::CallDeadlineExceeded {
                call_deadline_millis: 2_000,
                elapsed_millis: 2_100,
            },
        }),
    });
    let expected_settled =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Erase),
            failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
                disposition: AtRestPostEffectDisposition::SettledPostEffect,
                cause: Aes256GcmAtRestErrorCause::CallDeadlineExceeded {
                    call_deadline_millis: 2_000,
                    elapsed_millis: 2_100,
                },
            }),
        });
    let ambiguous_adapter =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Erase),
            failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
                disposition: AtRestPostEffectDisposition::AmbiguousInFlight,
                cause: Aes256GcmAtRestErrorCause::Clock(build_clock_error(
                    ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::PreEffectFailure),
                        cause: Some(ClockErrorCause::from_member_error(clock_member)),
                    },
                )),
            }),
        });
    let expected_ambiguous =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Erase),
            failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
                disposition: AtRestPostEffectDisposition::AmbiguousInFlight,
                cause: Aes256GcmAtRestErrorCause::Clock(build_clock_error(
                    ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::PreEffectFailure),
                        cause: Some(ClockErrorCause::from_member_error(clock_member)),
                    },
                )),
            }),
        });

    // Act
    let settled_family = settled_adapter.into_family_error();
    let ambiguous_family = ambiguous_adapter.into_family_error();
    let settled_downcast = settled_family.downcast_member_source::<Aes256GcmAtRestError>();
    let ambiguous_downcast = ambiguous_family.downcast_member_source::<Aes256GcmAtRestError>();
    let nested_clock_member = ambiguous_downcast
        .and_then(Aes256GcmAtRestError::inner_clock_error)
        .and_then(|err| err.downcast_member_source::<SyntheticClockMemberError>());

    // Assert
    assert_eq!(settled_family, expected_settled_family);
    assert!(!settled_family.has_recoverable_input());
    assert_eq!(settled_downcast, Some(&expected_settled));
    assert_eq!(ambiguous_family, expected_ambiguous_family);
    assert!(!ambiguous_family.has_recoverable_input());
    assert_eq!(ambiguous_downcast, Some(&expected_ambiguous));
    assert_eq!(nested_clock_member, Some(&clock_member));
} // into_family_error_post_effect_boxes_error_without_recoverable_input
