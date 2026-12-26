//! Unit tests for [`super::Aes256GcmAtRestError`] construction and non-consuming metadata and recoverable-input inspection (`CR-07`, `IW-05`).

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestContextFormDescriptor,
    AtRestCustodySubjectOverrides, AtRestPlaintextFormDescriptor, AtRestRecoverableInputOverrides,
    build_at_rest_custody_subject, build_at_rest_recoverable_input,
};
use at_rest_cipher_port::error::{
    AtRestCipherDisposition, AtRestPostEffectDisposition, AtRestPreEffectDisposition,
    AtRestRecoverableInputDescriptors,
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
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use super::test::SyntheticEntropyMemberFault;
use super::{
    Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorKind,
    Aes256GcmAtRestErrorNewParamsOverrides, Aes256GcmAtRestFailure,
    build_aes_256_gcm_at_rest_error, build_aes_256_gcm_at_rest_error_new_params,
};

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-NEW-PRE-EFFECT
/// Contract: Aes256GcmAtRestError::new under Aes256GcmAtRestFailure::PreEffect moves operation, disposition (ValueRefusal or PreEffectFailure), cause, and optional AtRestRecoverableInput directly into uniquely owned state.
/// Arrange: one ValueRefusal with Some(recoverable_input) and one PreEffectFailure with None built via build_aes_256_gcm_at_rest_error_new_params.
/// Act: construct both errors via Aes256GcmAtRestError::new.
/// Assert: both errors expose their exact operation, widened disposition, cause kind, and recoverable-input presence and independent descriptors.
#[test]
fn error_new_pre_effect_preserves_disposition_cause_and_recoverable_input() {
    // Arrange
    let expected_descriptors = AtRestRecoverableInputDescriptors::CustodySubject(
        AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            },
        },
    );
    let value_refusal_params =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                cause: Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
                    expected_context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                    actual_context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
                },
                recoverable_input: Some(build_at_rest_recoverable_input(
                    AtRestRecoverableInputOverrides::default(),
                )),
            }),
        });
    let pre_effect_params =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Open),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                cause: Aes256GcmAtRestErrorCause::AeadAuthenticationFailed {
                    context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                    ciphertext_and_tag_byte_length: 64,
                },
                recoverable_input: None,
            }),
        });

    // Act
    let value_refusal = Aes256GcmAtRestError::new(value_refusal_params);
    let pre_effect = Aes256GcmAtRestError::new(pre_effect_params);

    // Assert
    assert_eq!(value_refusal.operation(), AtRestCipherOperation::Seal);
    assert_eq!(
        value_refusal.disposition(),
        AtRestCipherDisposition::ValueRefusal
    );
    assert_eq!(
        value_refusal.cause_kind(),
        Aes256GcmAtRestErrorKind::KeySlotBindingMismatch
    );
    assert!(value_refusal.has_recoverable_input());
    assert_eq!(
        value_refusal.recoverable_input_descriptors(),
        Some(expected_descriptors)
    );
    assert_eq!(pre_effect.operation(), AtRestCipherOperation::Open);
    assert_eq!(
        pre_effect.disposition(),
        AtRestCipherDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_effect.cause_kind(),
        Aes256GcmAtRestErrorKind::AeadAuthenticationFailed
    );
    assert!(!pre_effect.has_recoverable_input());
    assert_eq!(pre_effect.recoverable_input_descriptors(), None);
} // error_new_pre_effect_preserves_disposition_cause_and_recoverable_input

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-NEW-POST-EFFECT
/// Contract: Aes256GcmAtRestError::new under Aes256GcmAtRestFailure::SettledOrAmbiguous constructs post-effect and ambiguous in-flight errors carrying zero recoverable input.
/// Arrange: one SettledPostEffect error and one AmbiguousInFlight error on Erase built via build_aes_256_gcm_at_rest_error_new_params.
/// Act: construct both errors via Aes256GcmAtRestError::new.
/// Assert: both errors report their widened post-effect disposition, exact cause, and zero recoverable input.
#[test]
fn error_new_post_effect_preserves_disposition_and_cause_with_no_recoverable_input() {
    // Arrange
    let settled_params =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Erase),
            failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
                disposition: AtRestPostEffectDisposition::SettledPostEffect,
                cause: Aes256GcmAtRestErrorCause::CallDeadlineExceeded {
                    call_deadline_millis: 5_000,
                    elapsed_millis: 5_250,
                },
            }),
        });
    let ambiguous_params =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Erase),
            failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
                disposition: AtRestPostEffectDisposition::AmbiguousInFlight,
                cause: Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted,
            }),
        });

    // Act
    let settled = Aes256GcmAtRestError::new(settled_params);
    let ambiguous = Aes256GcmAtRestError::new(ambiguous_params);

    // Assert
    assert_eq!(settled.operation(), AtRestCipherOperation::Erase);
    assert_eq!(
        settled.disposition(),
        AtRestCipherDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled.cause(),
        &Aes256GcmAtRestErrorCause::CallDeadlineExceeded {
            call_deadline_millis: 5_000,
            elapsed_millis: 5_250,
        }
    );
    assert!(!settled.has_recoverable_input());
    assert_eq!(ambiguous.operation(), AtRestCipherOperation::Erase);
    assert_eq!(
        ambiguous.disposition(),
        AtRestCipherDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous.cause(),
        &Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted
    );
    assert!(!ambiguous.has_recoverable_input());
} // error_new_post_effect_preserves_disposition_and_cause_with_no_recoverable_input

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-INSPECT-METADATA-AND-INNER-CAUSES
/// Contract: non-consuming inspectors project operation, widened disposition, cause reference, cause_kind, and inner EntropyError / ClockError borrows accurately across pre-effect and post-effect errors.
/// Arrange: a pre-effect error wrapping EntropyError and a post-effect error wrapping ClockError.
/// Act: invoke operation(), disposition(), cause(), cause_kind(), inner_entropy_error(), and inner_clock_error() on both errors.
/// Assert: every metadata projection, cause reference, and inner family-error borrow (with nested member-source downcasting) matches its expected value.
#[test]
fn error_inspectors_project_metadata_and_inner_family_causes_across_states() {
    // Arrange
    let entropy_member = SyntheticEntropyMemberFault {
        label: "draw_timeout",
    };
    let expected_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: Some(EntropyErrorCause::member_source(entropy_member)),
    });
    let expected_entropy_cause = Aes256GcmAtRestErrorCause::Entropy(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            cause: Some(EntropyErrorCause::member_source(entropy_member)),
        },
    ));
    let clock_member = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        diagnostic_code: Some(901_u32),
    });
    let expected_clock = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(clock_member)),
    });
    let expected_clock_cause =
        Aes256GcmAtRestErrorCause::Clock(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(clock_member)),
        }));
    let entropy_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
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
    let clock_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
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
    let entropy_cause = entropy_err.cause();
    let borrowed_entropy = entropy_err.inner_entropy_error();
    let clock_cause = clock_err.cause();
    let borrowed_clock = clock_err.inner_clock_error();

    // Assert
    assert_eq!(entropy_err.operation(), AtRestCipherOperation::Seal);
    assert_eq!(
        entropy_err.disposition(),
        AtRestCipherDisposition::PreEffectFailure
    );
    assert_eq!(entropy_cause, &expected_entropy_cause);
    assert_eq!(entropy_err.cause_kind(), Aes256GcmAtRestErrorKind::Entropy);
    assert_eq!(borrowed_entropy, Some(&expected_entropy));
    assert_eq!(
        borrowed_entropy.and_then(|e| e.downcast_member_source::<SyntheticEntropyMemberFault>()),
        Some(&entropy_member)
    );
    assert_eq!(entropy_err.inner_clock_error(), None);
    assert_eq!(clock_err.operation(), AtRestCipherOperation::Erase);
    assert_eq!(
        clock_err.disposition(),
        AtRestCipherDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(clock_cause, &expected_clock_cause);
    assert_eq!(clock_err.cause_kind(), Aes256GcmAtRestErrorKind::Clock);
    assert_eq!(borrowed_clock, Some(&expected_clock));
    assert_eq!(
        borrowed_clock.and_then(|e| e.downcast_member_source::<SyntheticClockMemberError>()),
        Some(&clock_member)
    );
    assert_eq!(clock_err.inner_entropy_error(), None);
} // error_inspectors_project_metadata_and_inner_family_causes_across_states

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-INSPECT-RECOVERABLE-PRESENT
/// Contract: when a pre-effect error carries Some(recoverable_input), non-consuming inspectors report true for has_recoverable_input, accurately classify single-use vs multi-use subjects, and project closed 3-arm AtRestRecoverableInputDescriptors.
/// Arrange: one error carrying a single-use EncapsulatedKey paired with a 32-byte pairwise session key, and one error carrying a multi-use EnvelopeSecretKey alone.
/// Act: query has_recoverable_input(), has_single_use_recoverable_subject(), and recoverable_input_descriptors() on both errors.
/// Assert: both report has_recoverable_input() == true, single-use flag distinguishes single-use from multi-use, and projected descriptors match SubjectWithPairwise and CustodySubject.
#[test]
fn error_recoverable_inspectors_project_descriptors_and_single_use_flag_when_present() {
    // Arrange
    let single_use_form = AtRestPlaintextFormDescriptor::EncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
        single_use: true,
    };
    let multi_use_form = AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
        key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
    };
    let session_key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let single_use_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            cause: Aes256GcmAtRestErrorCause::AeadEncryptionRejected {
                context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
                plaintext_byte_length: 64,
            },
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(single_use_form),
                        },
                    )),
                    pairwise_session_key: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(session_key_form),
                            secret_bytes: None,
                        },
                    )),
                },
            )),
        }),
    });
    let multi_use_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            cause: Aes256GcmAtRestErrorCause::ManagedKeySlotCapacityExhausted {
                active_slots: 8,
                max_managed_key_slots: 8,
            },
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(multi_use_form),
                        },
                    )),
                    pairwise_session_key: None,
                },
            )),
        }),
    });

    // Act
    let single_use_descriptors = single_use_err.recoverable_input_descriptors();
    let multi_use_descriptors = multi_use_err.recoverable_input_descriptors();

    // Assert
    assert!(single_use_err.has_recoverable_input());
    assert!(single_use_err.has_single_use_recoverable_subject());
    assert_eq!(
        single_use_descriptors,
        Some(AtRestRecoverableInputDescriptors::SubjectWithPairwise {
            subject_form: single_use_form,
            pairwise_session_key_form: session_key_form,
        })
    );
    assert!(multi_use_err.has_recoverable_input());
    assert!(!multi_use_err.has_single_use_recoverable_subject());
    assert_eq!(
        multi_use_descriptors,
        Some(AtRestRecoverableInputDescriptors::CustodySubject(
            multi_use_form
        ))
    );
} // error_recoverable_inspectors_project_descriptors_and_single_use_flag_when_present

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-INSPECT-RECOVERABLE-ABSENT
/// Contract: pre-effect errors holding None and post-effect errors both return false, false, and None from recoverable-input inspectors.
/// Arrange: one pre-effect error with recoverable_input: None and one SettledPostEffect error.
/// Act: evaluate has_recoverable_input(), has_single_use_recoverable_subject(), and recoverable_input_descriptors() on both errors.
/// Assert: all three inspectors report absence on both errors.
#[test]
fn error_recoverable_inspectors_report_absence_on_none_and_post_effect_states() {
    // Arrange
    let pre_effect_none =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides::default());
    let post_effect = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Erase),
        failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
            disposition: AtRestPostEffectDisposition::SettledPostEffect,
            cause: Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted,
        }),
    });

    // Act
    let pre_flags = (
        pre_effect_none.has_recoverable_input(),
        pre_effect_none.has_single_use_recoverable_subject(),
        pre_effect_none.recoverable_input_descriptors(),
    );
    let post_flags = (
        post_effect.has_recoverable_input(),
        post_effect.has_single_use_recoverable_subject(),
        post_effect.recoverable_input_descriptors(),
    );

    // Assert
    assert_eq!(pre_flags, (false, false, None));
    assert_eq!(post_flags, (false, false, None));
} // error_recoverable_inspectors_report_absence_on_none_and_post_effect_states
