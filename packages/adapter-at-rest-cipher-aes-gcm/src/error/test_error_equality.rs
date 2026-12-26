//! Unit tests for outer and test-configuration constant-time wrapper `PartialEq`/`Eq` across [`super`] (`CR-07`, `IW-05`).

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestContextFormDescriptor,
    AtRestCustodySubject, AtRestRecoverableInputOverrides, build_at_rest_recoverable_input,
};
use at_rest_cipher_port::error::{AtRestPostEffectDisposition, AtRestPreEffectDisposition};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberErrorOverrides, build_clock_error, build_synthetic_clock_member_error,
};
use entropy_port::error::{
    EntropyDisposition, EntropyErrorCause, EntropyErrorConstructorParamsOverrides,
    build_entropy_error,
};

use super::test::SyntheticEntropyMemberFault;
use super::{
    Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorNewParamsOverrides,
    Aes256GcmAtRestErrorSplitOverrides, Aes256GcmAtRestFailure, build_aes_256_gcm_at_rest_error,
    build_aes_256_gcm_at_rest_error_new_params, build_aes_256_gcm_at_rest_error_split,
};

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-EQ-MATCH
/// Contract: PartialEq::eq returns true for equal Aes256GcmAtRestErrorCause, Aes256GcmAtRestFailure, Aes256GcmAtRestErrorNewParams, Aes256GcmAtRestError, and Aes256GcmAtRestErrorSplit values across inner family outer equality and matching test-configuration secret wrapper bytes.
/// Arrange: matching pairs across causes (including EntropyError and ClockError with distinct opaque inner member labels), pre-effect and post-effect failures, new params, errors, and splits carrying equal secret wrapper payloads.
/// Act: evaluate PartialEq::eq across every pair.
/// Assert: every matching pair compares equal.
#[test]
fn partial_eq_matches_equal_causes_failures_params_errors_and_splits() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let left_entropy_cause = Aes256GcmAtRestErrorCause::Entropy(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            cause: Some(EntropyErrorCause::member_source(
                SyntheticEntropyMemberFault { label: "left" },
            )),
        },
    ));
    let right_entropy_cause = Aes256GcmAtRestErrorCause::Entropy(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            cause: Some(EntropyErrorCause::member_source(
                SyntheticEntropyMemberFault { label: "right" },
            )),
        },
    ));
    let left_pre_params =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                cause: Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable {
                    context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                },
                recoverable_input: Some(build_at_rest_recoverable_input(
                    AtRestRecoverableInputOverrides {
                        subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x5C_u8; AT_REST_AES_256_KEY_BYTES]),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
        });
    let right_pre_params =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                cause: Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable {
                    context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                },
                recoverable_input: Some(build_at_rest_recoverable_input(
                    AtRestRecoverableInputOverrides {
                        subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x5C_u8; AT_REST_AES_256_KEY_BYTES]),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
        });
    let left_post_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Erase),
        failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
            disposition: AtRestPostEffectDisposition::SettledPostEffect,
            cause: Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted,
        }),
    });
    let right_post_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Erase),
        failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
            disposition: AtRestPostEffectDisposition::SettledPostEffect,
            cause: Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted,
        }),
    });
    let left_pre_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            cause: Aes256GcmAtRestErrorCause::Clock(build_clock_error(
                ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::PreEffectFailure),
                    cause: Some(ClockErrorCause::from_member_error(
                        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                            diagnostic_code: Some(1_u32),
                            ..Default::default()
                        }),
                    )),
                },
            )),
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x3D_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
    });
    let right_pre_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            cause: Aes256GcmAtRestErrorCause::Clock(build_clock_error(
                ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::PreEffectFailure),
                    cause: Some(ClockErrorCause::from_member_error(
                        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                            diagnostic_code: Some(2_u32),
                            ..Default::default()
                        }),
                    )),
                },
            )),
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x3D_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
    });
    let left_split = build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides {
        unconsumed_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x7A_u8; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let right_split = build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides {
        unconsumed_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x7A_u8; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    // Act
    let causes_eq = left_entropy_cause == right_entropy_cause;
    let params_eq = left_pre_params == right_pre_params;
    let failures_eq = left_pre_params.failure == right_pre_params.failure;
    let pre_err_eq = left_pre_err == right_pre_err;
    let post_err_eq = left_post_err == right_post_err;
    let splits_eq = left_split == right_split;

    // Assert
    assert!(causes_eq);
    assert!(params_eq);
    assert!(failures_eq);
    assert!(pre_err_eq);
    assert!(post_err_eq);
    assert!(splits_eq);
} // partial_eq_matches_equal_causes_failures_params_errors_and_splits

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-EQ-MISMATCH
/// Contract: PartialEq::eq returns false whenever operation, disposition, failure arm, cause variant/payload (including inner EntropyError or ClockError outer disposition), recoverable-input presence, or test-configuration secret wrapper bytes differ.
/// Arrange: base values paired with counterparts differing in each individual dimension across causes, failures, params, errors, and splits.
/// Act: evaluate PartialEq::eq across every mismatched pair.
/// Assert: every mismatched pair compares unequal.
#[test]
fn partial_eq_detects_outer_cause_and_test_config_secret_content_mismatches() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let entropy_pre = Aes256GcmAtRestErrorCause::Entropy(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            ..Default::default()
        },
    ));
    let entropy_refusal = Aes256GcmAtRestErrorCause::Entropy(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            ..Default::default()
        },
    ));
    let clock_pre =
        Aes256GcmAtRestErrorCause::Clock(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            ..Default::default()
        }));
    let clock_refusal =
        Aes256GcmAtRestErrorCause::Clock(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            ..Default::default()
        }));
    let pre_failure = Aes256GcmAtRestFailure::PreEffect {
        disposition: AtRestPreEffectDisposition::ValueRefusal,
        cause: Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted,
        recoverable_input: None,
    };
    let post_failure = Aes256GcmAtRestFailure::SettledOrAmbiguous {
        disposition: AtRestPostEffectDisposition::SettledPostEffect,
        cause: Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted,
    };
    let base_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            cause: Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 32 },
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x11_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
    });
    let diff_secret_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            cause: Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 32 },
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x22_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
    });
    let diff_presence_err =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                cause: Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 32 },
                recoverable_input: None,
            }),
        });
    let diff_operation_err =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Open),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                cause: Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 32 },
                recoverable_input: Some(build_at_rest_recoverable_input(
                    AtRestRecoverableInputOverrides {
                        subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x11_u8; AT_REST_AES_256_KEY_BYTES]),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
        });
    let diff_disposition_err =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                cause: Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 32 },
                recoverable_input: Some(build_at_rest_recoverable_input(
                    AtRestRecoverableInputOverrides {
                        subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x11_u8; AT_REST_AES_256_KEY_BYTES]),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
        });
    let diff_cause_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::PreEffect {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            cause: Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 12 },
            recoverable_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x11_u8; AT_REST_AES_256_KEY_BYTES]),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
    });
    let post_state_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        failure: Some(Aes256GcmAtRestFailure::SettledOrAmbiguous {
            disposition: AtRestPostEffectDisposition::SettledPostEffect,
            cause: Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 32 },
        }),
    });
    let split_a = build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides {
        unconsumed_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x11_u8; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let split_b = build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides {
        unconsumed_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                subject: Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(vec![0x22_u8; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let params_a =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            ..Default::default()
        });
    let params_b =
        build_aes_256_gcm_at_rest_error_new_params(Aes256GcmAtRestErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Erase),
            ..Default::default()
        });

    // Act
    let mismatches = [
        entropy_pre == entropy_refusal,
        clock_pre == clock_refusal,
        pre_failure == post_failure,
        post_failure == pre_failure,
        params_a == params_b,
        base_err == diff_secret_err,
        base_err == diff_presence_err,
        base_err == diff_operation_err,
        base_err == diff_disposition_err,
        base_err == diff_cause_err,
        diff_presence_err == post_state_err,
        split_a == split_b,
    ];

    // Assert
    assert!(mismatches.into_iter().all(|is_equal| !is_equal));
} // partial_eq_detects_outer_cause_and_test_config_secret_content_mismatches
