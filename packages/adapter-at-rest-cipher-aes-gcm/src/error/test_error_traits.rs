//! Unit tests for `std::error::Error::source` and secret-free `Debug`/`Display` and drop cleanup across [`super`] (`CR-07`, `IW-05`).

use std::error::Error;

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestCipherOperation,
    AtRestContextFormDescriptor, AtRestCustodySubject, AtRestRecoverableInputOverrides,
    build_at_rest_recoverable_input,
};
use at_rest_cipher_port::error::{AtRestPostEffectDisposition, AtRestPreEffectDisposition};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError, build_single_use_wrapper,
};
use clock_port::declaration::{ClockDeclarationError, ClockOperationKind};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorCause, EntropyErrorConstructorParamsOverrides,
    build_entropy_error,
};

use crate::declaration::Aes256GcmAtRestDeclarationError;

use super::test::{SyntheticEntropyMemberFault, build_all_nineteen_causes};
use super::{
    Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorKind, Aes256GcmAtRestErrorNewParamsOverrides,
    Aes256GcmAtRestErrorSplitOverrides, Aes256GcmAtRestFailure, build_aes_256_gcm_at_rest_error,
    build_aes_256_gcm_at_rest_error_new_params, build_aes_256_gcm_at_rest_error_split,
};

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-STD-SOURCE-UPSTREAM
/// Contract: std::error::Error::source returns Some(cause) on all 8 upstream-error-preserving variants, preserving nested EntropyError and ClockError source chains unchanged.
/// Arrange: 8 Aes256GcmAtRestError instances covering Entropy, Clock, EntropyDeclaration, ClockDeclaration, AdapterDeclaration, PortDeclaration, SecretCustody, and SingleUseCustody.
/// Act: invoke std::error::Error::source() on each error and downcast each borrowed source to its exact upstream error type (and nested member source for Entropy and Clock).
/// Assert: every upstream variant yields Some(&expected_upstream_error) and Entropy/Clock preserve nested member-source downcasting.
#[test]
fn std_error_source_exposes_all_eight_upstream_causes_unchanged() {
    // Arrange
    let entropy_member = SyntheticEntropyMemberFault {
        label: "source_chain_entropy",
    };
    let clock_member = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        diagnostic_code: Some(309_u32),
    });
    let expected_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: Some(EntropyErrorCause::member_source(entropy_member)),
    });
    let expected_clock = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(clock_member)),
    });
    let expected_entropy_decl = EntropyDeclarationError::ZeroMinDrawByteLength;
    let expected_clock_decl = ClockDeclarationError::ZeroWallClockTimestamp;
    let expected_adapter_decl =
        Aes256GcmAtRestDeclarationError::OperationNotAdmittedByHolderScope {
            operation: AtRestCipherOperation::Erase,
        };
    let expected_port_decl = AtRestCipherDeclarationError::EmptyAcceptedContextForms;
    let expected_secret = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::DecryptedCredential,
    };
    let expected_single_use = SingleUseWrapperError::PayloadKindMismatch {
        expected_kind: SingleUsePayloadKind::Secret,
        actual_kind: SingleUsePayloadKind::Public,
    };

    let entropy_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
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
        ..Default::default()
    });
    let clock_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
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
        ..Default::default()
    });
    let entropy_decl_err =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                cause: Aes256GcmAtRestErrorCause::EntropyDeclaration(expected_entropy_decl),
                recoverable_input: None,
            }),
            ..Default::default()
        });
    let clock_decl_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            cause: Aes256GcmAtRestErrorCause::ClockDeclaration(expected_clock_decl),
            recoverable_input: None,
        }),
        ..Default::default()
    });
    let adapter_decl_err =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                cause: Aes256GcmAtRestErrorCause::AdapterDeclaration(expected_adapter_decl.clone()),
                recoverable_input: None,
            }),
            ..Default::default()
        });
    let port_decl_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            cause: Aes256GcmAtRestErrorCause::PortDeclaration(expected_port_decl.clone()),
            recoverable_input: None,
        }),
        ..Default::default()
    });
    let secret_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            cause: Aes256GcmAtRestErrorCause::SecretCustody(expected_secret),
            recoverable_input: None,
        }),
        ..Default::default()
    });
    let single_use_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            cause: Aes256GcmAtRestErrorCause::SingleUseCustody(expected_single_use),
            recoverable_input: None,
        }),
        ..Default::default()
    });

    // Act
    let src_entropy = entropy_err
        .source()
        .and_then(|s| s.downcast_ref::<EntropyError>());
    let nested_entropy = src_entropy
        .and_then(|e| e.source())
        .and_then(|s| s.downcast_ref::<SyntheticEntropyMemberFault>());
    let src_clock = clock_err
        .source()
        .and_then(|s| s.downcast_ref::<ClockError>());
    let nested_clock = src_clock
        .and_then(|c| c.source())
        .and_then(|s| s.downcast_ref::<SyntheticClockMemberError>());
    let src_entropy_decl = entropy_decl_err
        .source()
        .and_then(|s| s.downcast_ref::<EntropyDeclarationError>());
    let src_clock_decl = clock_decl_err
        .source()
        .and_then(|s| s.downcast_ref::<ClockDeclarationError>());
    let src_adapter_decl = adapter_decl_err
        .source()
        .and_then(|s| s.downcast_ref::<Aes256GcmAtRestDeclarationError>());
    let src_port_decl = port_decl_err
        .source()
        .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>());
    let src_secret = secret_err
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let src_single_use = single_use_err
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>());

    // Assert
    assert_eq!(src_entropy, Some(&expected_entropy));
    assert_eq!(nested_entropy, Some(&entropy_member));
    assert_eq!(src_clock, Some(&expected_clock));
    assert_eq!(nested_clock, Some(&clock_member));
    assert_eq!(src_entropy_decl, Some(&expected_entropy_decl));
    assert_eq!(src_clock_decl, Some(&expected_clock_decl));
    assert_eq!(src_adapter_decl, Some(&expected_adapter_decl));
    assert_eq!(src_port_decl, Some(&expected_port_decl));
    assert_eq!(src_secret, Some(&expected_secret));
    assert_eq!(src_single_use, Some(&expected_single_use));
} // std_error_source_exposes_all_eight_upstream_causes_unchanged

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-STD-SOURCE-LOCAL-NONE
/// Contract: std::error::Error::source returns None on all 11 confined local adapter failure variants so private aes-gcm and tokio error types never leak.
/// Arrange: all 11 confined local Aes256GcmAtRestErrorCause variants wrapped in Aes256GcmAtRestError.
/// Act: evaluate std::error::Error::source() on every one of the 11 errors.
/// Assert: all 11 local errors return None from Error::source().
#[test]
fn std_error_source_returns_none_on_all_eleven_local_causes() {
    // Arrange
    let local_errors: Vec<(Aes256GcmAtRestErrorKind, _)> = build_all_nineteen_causes()
        .into_iter()
        .filter(|(kind, _)| {
            !matches!(
                kind,
                Aes256GcmAtRestErrorKind::Entropy
                    | Aes256GcmAtRestErrorKind::Clock
                    | Aes256GcmAtRestErrorKind::EntropyDeclaration
                    | Aes256GcmAtRestErrorKind::ClockDeclaration
                    | Aes256GcmAtRestErrorKind::AdapterDeclaration
                    | Aes256GcmAtRestErrorKind::PortDeclaration
                    | Aes256GcmAtRestErrorKind::SecretCustody
                    | Aes256GcmAtRestErrorKind::SingleUseCustody
            )
        })
        .map(|(kind, cause)| {
            let err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
                failure: Some(Aes256GcmAtRestFailure::PreEffect {
                    disposition: AtRestPreEffectDisposition::PreEffectFailure,
                    cause,
                    recoverable_input: None,
                }),
                ..Default::default()
            });
            (kind, err)
        })
        .collect();

    // Act
    let source_absent_count = local_errors
        .iter()
        .filter(|(_, err)| err.source().is_none())
        .count();

    // Assert
    assert_eq!(local_errors.len(), 11);
    assert_eq!(source_absent_count, 11);
} // std_error_source_returns_none_on_all_eleven_local_causes

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-DEBUG-DISPLAY-SECRET-FREE-AND-DROP-ZEROIZE
/// Contract: Debug and Display across Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestFailure, Aes256GcmAtRestErrorNewParams, and Aes256GcmAtRestErrorSplit render closed identifier spellings, non-secret numeric bounds, and AtRestRecoverableInputDescriptors with zero raw secret bytes, and unextracted wrappers drop cleanly.
/// Arrange: all 19 cause variants plus pre-effect and post-effect errors, params, and splits holding 32-byte ASCII canary secret payloads inside SingleUseWrapper and SecretWrapper.
/// Act: format all 19 causes and every error/params/failure/split value via Debug and Display, then drop unextracted instances.
/// Assert: rendered diagnostics contain canonical closed spellings and numeric bounds across all 19 causes and zero canary secret bytes or numeric byte dumps.
#[test]
fn debug_and_display_render_closed_spellings_with_zero_secret_bytes_and_drop_cleans_up() {
    // Arrange
    let subject_canary = b"CANARY_ADAPTER_SINGLE_USE_SECRET";
    let key_canary = b"CANARY_ADAPTER_PAIRWISE_KEY_32BY";
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let all_causes = build_all_nineteen_causes();
    let canary_params =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                cause: Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
                    expected_context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                    actual_context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
                },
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
    let canary_error = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            cause: Aes256GcmAtRestErrorCause::AeadEncryptionRejected {
                context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                plaintext_byte_length: 32,
            },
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
    let post_effect_params =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Erase),
            failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
                disposition: AtRestPostEffectDisposition::SettledPostEffect,
                cause: Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted,
            }),
        });
    let canary_split = build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides {
        error: Some(build_aes_256_gcm_at_rest_error(
            Aes256GcmAtRestErrorNewParamsOverrides {
                operation: Some(AtRestCipherOperation::Open),
                failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
                    disposition: AtRestPostEffectDisposition::AmbiguousInFlight,
                    cause: Aes256GcmAtRestErrorCause::CallDeadlineExceeded {
                        call_deadline_millis: 5_000,
                        elapsed_millis: 5_100,
                    },
                }),
            },
        )),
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
    });

    // Act
    let cause_renderings: Vec<(Aes256GcmAtRestErrorKind, String, String)> = all_causes
        .iter()
        .map(|(kind, cause)| (*kind, format!("{cause:?}"), format!("{cause}")))
        .collect();
    let all_causes_display: String = cause_renderings
        .iter()
        .map(|(_, _, display_text)| display_text.as_str())
        .collect::<Vec<_>>()
        .join(" | ");
    let combined_canary = format!(
        "{canary_params:?} | {post_effect_params:?} | {canary_error:?} | {canary_error} | {canary_split:?} | {}",
        canary_split.error
    );
    drop(canary_params);
    drop(canary_error);
    drop(canary_split);

    // Assert
    for (kind, debug_text, display_text) in &cause_renderings {
        assert!(
            !debug_text.is_empty(),
            "Debug text empty for {}",
            kind.name()
        );
        assert!(
            display_text.contains(kind.name()),
            "Display '{display_text}' must contain kind spelling '{}'",
            kind.name()
        );
    }
    assert!(all_causes_display.contains("active_slots=16, max_managed_key_slots=16"));
    assert!(all_causes_display.contains("expected_bytes=32, actual_bytes=12"));
    assert!(
        all_causes_display
            .contains("started_monotonic_millis=9000, observed_monotonic_millis=8999")
    );
    assert!(combined_canary.contains("seal"));
    assert!(combined_canary.contains("pre_effect_failure"));
    assert!(combined_canary.contains("aead_encryption_rejected"));
    assert!(combined_canary.contains("plaintext_byte_length=32"));
    assert!(combined_canary.contains("call_deadline_millis=5000, elapsed_millis=5100"));
    assert!(combined_canary.contains("recoverable_subject=single_use_buffer"));
    assert!(combined_canary.contains("recoverable_session_key=true"));
    assert!(combined_canary.contains("holder_keyring_root_evm"));
    assert!(combined_canary.contains("holder_keyring_reader_evm"));
    assert!(combined_canary.contains("ambiguous_in_flight_failure"));
    assert!(combined_canary.contains("blocking_crypto_task_aborted"));
    assert!(!combined_canary.contains("CANARY_ADAPTER"));
    assert!(!combined_canary.contains("67, 65, 78, 65"));
} // debug_and_display_render_closed_spellings_with_zero_secret_bytes_and_drop_cleans_up
