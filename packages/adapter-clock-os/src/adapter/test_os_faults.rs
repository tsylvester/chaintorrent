//! Unit tests proving pre-epoch wall-clock confinement, out-of-range readings and retry arithmetic overflow, OS timer unavailability confinement, and post-sample `ClockDeclaration` value refusals for [`super`].

#![allow(clippy::expect_used)]

use std::time::Duration;

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockOperationKind, ClockRequestForm,
    ClockRequestProductOverrides, ClockRequestView, ClockStagePlanParamsOverrides,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_request_product,
    build_clock_stage_plan_params, build_freshness_window_bounds, build_retry_backoff_bounds,
};
use clock_port::error::ClockDisposition;
use clock_port::port::{
    ClockInvocationEnvelope, ClockPortParamsOverrides, ClockPortPayloadOverrides, IClockPort,
    build_clock_port_params, build_clock_port_payload,
};

use crate::declaration::{
    OS_CLOCK_MAX_REPRESENTABLE_MILLIS, OsClockDeclarationOverrides, build_os_clock_declaration,
};
use crate::error::{
    OsClockDomain, OsClockError, OsClockErrorConstructorParamsOverrides, OsClockErrorDetail,
    OsClockSyscallDiagnostic, build_os_clock_error,
};
use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, OsClockSettingsOverrides, build_os_clock_settings,
};

use super::interface::{InternalClockBackend, OsClockAdapter};
use super::mock::{
    OsClockAdapterConstructorParamsOverrides, build_os_clock_adapter_constructor_params,
};
use super::test::build_paused_runtime;

/// Covers: XA-06, BRANCH-OS-CLOCK-INVOKE-WALL-CLOCK-BEFORE-UNIX-EPOCH
/// Contract: pre-epoch SystemTimeError and zero-millisecond wall-clock readings both classify as PreEffectFailure recovering WallClockBeforeUnixEpoch, recording SystemTimeError's underflow duration as the syscall diagnostic.
/// Arrange: WallClockSystemTimeError { underflow_millis: 42 } adapter on WallClockSample and WallClockDuration(Duration::ZERO) adapter on FreshnessWindowCheck.
/// Act: invoke both adapters inside a paused Tokio runtime.
/// Assert: both equal their expected PreEffectFailure ClockError and OsClockError with WallClockBeforeUnixEpoch and refusal_detail() None; the SystemTimeError path carries SystemTimeUnderflow { underflow_millis: 42 } and the zero-millisecond path has syscall_diagnostic() == None.
#[test]
fn invoke_confines_pre_epoch_system_time_error_and_zero_wall_clock() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });
    let freshness_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides::default());
    let freshness_form = ClockRequestForm::FreshnessWindowCheck(freshness_bounds);

    // Act
    let (sys_err, zero_err) = runtime.block_on(async {
        let sys_adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration.clone()),
            }),
            InternalClockBackend::WallClockSystemTimeError {
                underflow_millis: 42_u64,
            },
        )
        .expect("matching settings and declaration construct adapter");
        let first = sys_adapter
            .invoke(
                build_clock_port_params(ClockPortParamsOverrides::default()),
                build_clock_port_payload(ClockPortPayloadOverrides::default()),
            )
            .await
            .expect_err("pre-epoch SystemTimeError must fail");

        let zero_adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration),
            }),
            InternalClockBackend::WallClockDuration(Duration::ZERO),
        )
        .expect("matching settings and declaration construct adapter");
        let second = zero_adapter
            .invoke(
                build_clock_port_params(ClockPortParamsOverrides {
                    plan_params: Some(build_clock_stage_plan_params(
                        ClockStagePlanParamsOverrides {
                            required_authority_scope: None,
                            requested_form: Some(freshness_form),
                        },
                    )),
                }),
                build_clock_port_payload(ClockPortPayloadOverrides {
                    idempotency_key: None,
                    envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                        ClockRequestProductOverrides {
                            form: Some(freshness_form),
                            view: Some(ClockRequestView::FreshnessWindowCheck {
                                anchor_millis: 1_700_000_000_000_u64,
                                require_nonzero_unix_anchor: true,
                            }),
                        },
                    ))),
                }),
            )
            .await
            .expect_err("zero wall-clock millis must fail");
        (first, second)
    });

    // Assert
    let expected_sys = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::WallClockBeforeUnixEpoch {
            operation: ClockOperationKind::WallClockSample,
        }),
    });
    assert_eq!(sys_err, expected_sys.into_clock_error());
    assert_eq!(sys_err.disposition(), ClockDisposition::PreEffectFailure);
    assert_eq!(sys_err.refusal_detail(), None);
    let recovered_sys = sys_err
        .downcast_member_source::<OsClockError>()
        .expect("downcasts to OsClockError");
    assert_eq!(recovered_sys, &expected_sys);
    assert_eq!(
        recovered_sys.detail(),
        OsClockErrorDetail::WallClockBeforeUnixEpoch {
            operation: ClockOperationKind::WallClockSample,
        }
    );
    assert_eq!(
        recovered_sys.syscall_diagnostic(),
        Some(OsClockSyscallDiagnostic::SystemTimeUnderflow {
            underflow_millis: 42_u64,
        })
    );

    let expected_zero = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::WallClockBeforeUnixEpoch {
            operation: ClockOperationKind::FreshnessWindowCheck,
        }),
    });
    assert_eq!(zero_err, expected_zero.into_clock_error());
    assert_eq!(zero_err.disposition(), ClockDisposition::PreEffectFailure);
    assert_eq!(zero_err.refusal_detail(), None);
    let recovered_zero = zero_err
        .downcast_member_source::<OsClockError>()
        .expect("downcasts to OsClockError");
    assert_eq!(recovered_zero, &expected_zero);
    assert_eq!(
        recovered_zero.detail(),
        OsClockErrorDetail::WallClockBeforeUnixEpoch {
            operation: ClockOperationKind::FreshnessWindowCheck,
        }
    );
    assert_eq!(recovered_zero.syscall_diagnostic(), None);
} // invoke_confines_pre_epoch_system_time_error_and_zero_wall_clock

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-INVOKE-READING-OUT-OF-RANGE
/// Contract: wall-clock or monotonic readings overflowing u64::try_from or exceeding OS_CLOCK_MAX_REPRESENTABLE_MILLIS, and RetryBackoffWait checked_add or Instant::checked_add overflows, fail closed with PreEffectFailure recovering ReadingOutOfRange.
/// Arrange: table of six out-of-range backend configurations covering Wall, Monotonic, and RetryTimer domains.
/// Act: invoke each adapter with its corresponding request inside a paused Tokio runtime.
/// Assert: every case equals the expected whole ClockError with PreEffectFailure and refusal_detail() None, recovering OsClockErrorDetail::ReadingOutOfRange with its exact OsClockDomain and ClockOperationKind.
#[test]
fn invoke_refuses_out_of_range_readings_and_retry_arithmetic_overflows() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });
    let over_max = Duration::from_millis(OS_CLOCK_MAX_REPRESENTABLE_MILLIS.saturating_add(1_u64));
    let at_max = Duration::from_millis(OS_CLOCK_MAX_REPRESENTABLE_MILLIS);
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
    let cases = [
        (
            "wall exceeds OS_CLOCK_MAX_REPRESENTABLE_MILLIS (BRANCH-OS-CLOCK-INVOKE-READING-OUT-OF-RANGE)",
            InternalClockBackend::WallClockDuration(over_max),
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides::default()),
            OsClockDomain::Wall,
            ClockOperationKind::WallClockSample,
        ),
        (
            "wall u64::try_from overflow (BRANCH-OS-CLOCK-INVOKE-READING-OUT-OF-RANGE)",
            InternalClockBackend::WallClockDuration(Duration::MAX),
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides::default()),
            OsClockDomain::Wall,
            ClockOperationKind::WallClockSample,
        ),
        (
            "monotonic exceeds OS_CLOCK_MAX_REPRESENTABLE_MILLIS (BRANCH-OS-CLOCK-INVOKE-READING-OUT-OF-RANGE)",
            InternalClockBackend::MonotonicDuration(over_max),
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(ClockRequestForm::MonotonicSample),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(ClockRequestForm::MonotonicSample),
                        view: Some(ClockRequestView::MonotonicSample),
                    },
                ))),
            }),
            OsClockDomain::Monotonic,
            ClockOperationKind::MonotonicSample,
        ),
        (
            "monotonic u64::try_from overflow (BRANCH-OS-CLOCK-INVOKE-READING-OUT-OF-RANGE)",
            InternalClockBackend::MonotonicDuration(Duration::MAX),
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(ClockRequestForm::MonotonicSample),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(ClockRequestForm::MonotonicSample),
                        view: Some(ClockRequestView::MonotonicSample),
                    },
                ))),
            }),
            OsClockDomain::Monotonic,
            ClockOperationKind::MonotonicSample,
        ),
        (
            "retry started_monotonic + computed_wait exceeds representable ceiling (BRANCH-OS-CLOCK-INVOKE-READING-OUT-OF-RANGE)",
            InternalClockBackend::MonotonicDuration(at_max),
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(retry_form),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(retry_form),
                        view: Some(ClockRequestView::RetryBackoffWait {
                            attempt_index: 0_u32,
                            jitter_millis: 0_u64,
                            computed_wait_millis: 250_u64,
                        }),
                    },
                ))),
            }),
            OsClockDomain::RetryTimer,
            ClockOperationKind::RetryBackoffWait,
        ),
        (
            "retry Instant::checked_add overflow (BRANCH-OS-CLOCK-INVOKE-READING-OUT-OF-RANGE)",
            InternalClockBackend::RetryInstantAddOverflow,
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(retry_form),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(retry_form),
                        view: Some(ClockRequestView::RetryBackoffWait {
                            attempt_index: 0_u32,
                            jitter_millis: 0_u64,
                            computed_wait_millis: 250_u64,
                        }),
                    },
                ))),
            }),
            OsClockDomain::RetryTimer,
            ClockOperationKind::RetryBackoffWait,
        ),
    ];

    runtime.block_on(async {
        for (case_name, backend, port_params, port_payload, expected_domain, expected_op) in cases {
            let adapter = OsClockAdapter::with_test_backend(
                build_os_clock_adapter_constructor_params(
                    OsClockAdapterConstructorParamsOverrides {
                        settings: Some(settings),
                        declaration: Some(declaration.clone()),
                    },
                ),
                backend,
            )
            .expect("matching settings and declaration construct adapter");

            // Act
            let actual_err = adapter
                .invoke(port_params, port_payload)
                .await
                .expect_err("out-of-range reading must fail closed");

            // Assert
            let expected = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
                detail: Some(OsClockErrorDetail::ReadingOutOfRange {
                    domain: expected_domain,
                    operation: expected_op,
                }),
            });
            assert_eq!(actual_err, expected.into_clock_error(), "{case_name}");
            assert_eq!(
                actual_err.disposition(),
                ClockDisposition::PreEffectFailure,
                "{case_name}"
            );
            assert_eq!(actual_err.refusal_detail(), None, "{case_name}");
            assert_eq!(
                actual_err.downcast_member_source::<OsClockError>(),
                Some(&expected),
                "{case_name}"
            );
        }
    });
} // invoke_refuses_out_of_range_readings_and_retry_arithmetic_overflows

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-INVOKE-TIMER-UNAVAILABLE
/// Contract: monotonic clock regression (checked_duration_since returning None) and timer subsystem faults resolve to PreEffectFailure recovering TimerUnavailable.
/// Arrange: MonotonicRegression adapter on MonotonicSample and TimerSubsystemFault { domain: RetryTimer } adapter on RetryBackoffWait.
/// Act: invoke both adapters inside a paused Tokio runtime.
/// Assert: both equal their expected PreEffectFailure ClockError and OsClockError with TimerUnavailable carrying the exact domain and operation, refusal_detail() None, and syscall_diagnostic() == None.
#[test]
fn invoke_confines_monotonic_regression_and_timer_subsystem_fault_as_timer_unavailable() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);

    // Act
    let (reg_err, timer_err) = runtime.block_on(async {
        let reg_adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration.clone()),
            }),
            InternalClockBackend::MonotonicRegression,
        )
        .expect("matching settings and declaration construct adapter");
        let first = reg_adapter
            .invoke(
                build_clock_port_params(ClockPortParamsOverrides {
                    plan_params: Some(build_clock_stage_plan_params(
                        ClockStagePlanParamsOverrides {
                            required_authority_scope: None,
                            requested_form: Some(ClockRequestForm::MonotonicSample),
                        },
                    )),
                }),
                build_clock_port_payload(ClockPortPayloadOverrides {
                    idempotency_key: None,
                    envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                        ClockRequestProductOverrides {
                            form: Some(ClockRequestForm::MonotonicSample),
                            view: Some(ClockRequestView::MonotonicSample),
                        },
                    ))),
                }),
            )
            .await
            .expect_err("monotonic regression must return TimerUnavailable");

        let timer_adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration),
            }),
            InternalClockBackend::TimerSubsystemFault {
                domain: OsClockDomain::RetryTimer,
            },
        )
        .expect("matching settings and declaration construct adapter");
        let second = timer_adapter
            .invoke(
                build_clock_port_params(ClockPortParamsOverrides {
                    plan_params: Some(build_clock_stage_plan_params(
                        ClockStagePlanParamsOverrides {
                            required_authority_scope: None,
                            requested_form: Some(retry_form),
                        },
                    )),
                }),
                build_clock_port_payload(ClockPortPayloadOverrides {
                    idempotency_key: None,
                    envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                        ClockRequestProductOverrides {
                            form: Some(retry_form),
                            view: Some(ClockRequestView::RetryBackoffWait {
                                attempt_index: 0_u32,
                                jitter_millis: 0_u64,
                                computed_wait_millis: 250_u64,
                            }),
                        },
                    ))),
                }),
            )
            .await
            .expect_err("timer subsystem fault must return TimerUnavailable");
        (first, second)
    });

    // Assert
    let expected_reg = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::TimerUnavailable {
            domain: OsClockDomain::Monotonic,
            operation: ClockOperationKind::MonotonicSample,
        }),
    });
    assert_eq!(reg_err, expected_reg.into_clock_error());
    assert_eq!(reg_err.disposition(), ClockDisposition::PreEffectFailure);
    assert_eq!(reg_err.refusal_detail(), None);
    let recovered_reg = reg_err
        .downcast_member_source::<OsClockError>()
        .expect("downcasts to OsClockError");
    assert_eq!(recovered_reg, &expected_reg);
    assert_eq!(
        recovered_reg.detail(),
        OsClockErrorDetail::TimerUnavailable {
            domain: OsClockDomain::Monotonic,
            operation: ClockOperationKind::MonotonicSample,
        }
    );
    assert_eq!(recovered_reg.syscall_diagnostic(), None);

    let expected_timer = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::TimerUnavailable {
            domain: OsClockDomain::RetryTimer,
            operation: ClockOperationKind::RetryBackoffWait,
        }),
    });
    assert_eq!(timer_err, expected_timer.into_clock_error());
    assert_eq!(timer_err.disposition(), ClockDisposition::PreEffectFailure);
    assert_eq!(timer_err.refusal_detail(), None);
    let recovered_timer = timer_err
        .downcast_member_source::<OsClockError>()
        .expect("downcasts to OsClockError");
    assert_eq!(recovered_timer, &expected_timer);
    assert_eq!(
        recovered_timer.detail(),
        OsClockErrorDetail::TimerUnavailable {
            domain: OsClockDomain::RetryTimer,
            operation: ClockOperationKind::RetryBackoffWait,
        }
    );
    assert_eq!(recovered_timer.syscall_diagnostic(), None);
} // invoke_confines_monotonic_regression_and_timer_subsystem_fault_as_timer_unavailable

/// Covers: XA-10, BRANCH-OS-CLOCK-INVOKE-POST-SAMPLE-VALUE-REFUSAL
/// Contract: when post-wait ClockTimestampProduct::encode rejects a regressed completion timestamp with ClockDeclarationError::MonotonicCompletionRegression, invoke wraps it unchanged as ValueRefusal via OsClockError::from.
/// Arrange: RetryPostWaitMonotonicRegression { started_monotonic_millis: 10_000 } adapter and a valid 250 ms RetryBackoffWait request.
/// Act: invoke RetryBackoffWait inside a paused Tokio runtime.
/// Assert: returns the expected whole ClockError with ClockDisposition::ValueRefusal, refusal_detail() None, and downcast_member_source::<OsClockError>() recovering OsClockErrorDetail::ClockDeclaration(ClockDeclarationError::MonotonicCompletionRegression) with min_expected_millis 10_250 and actual_completed_millis 10_000.
#[test]
fn invoke_maps_post_sample_timestamp_encode_refusal_to_os_clock_value_refusal() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
    let expected = OsClockError::from(ClockDeclarationError::MonotonicCompletionRegression {
        min_expected_millis: 10_250_u64,
        actual_completed_millis: 10_000_u64,
    });

    // Act
    let actual_err = runtime.block_on(async {
        let adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration),
            }),
            InternalClockBackend::RetryPostWaitMonotonicRegression {
                started_monotonic_millis: 10_000_u64,
            },
        )
        .expect("matching settings and declaration construct adapter");
        adapter
            .invoke(
                build_clock_port_params(ClockPortParamsOverrides {
                    plan_params: Some(build_clock_stage_plan_params(
                        ClockStagePlanParamsOverrides {
                            required_authority_scope: None,
                            requested_form: Some(retry_form),
                        },
                    )),
                }),
                build_clock_port_payload(ClockPortPayloadOverrides {
                    idempotency_key: None,
                    envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                        ClockRequestProductOverrides {
                            form: Some(retry_form),
                            view: Some(ClockRequestView::RetryBackoffWait {
                                attempt_index: 0_u32,
                                jitter_millis: 0_u64,
                                computed_wait_millis: 250_u64,
                            }),
                        },
                    ))),
                }),
            )
            .await
            .expect_err("post-wait monotonic regression must fail timestamp encode")
    });

    // Assert
    assert_eq!(actual_err, expected.into_clock_error());
    assert_eq!(actual_err.disposition(), ClockDisposition::ValueRefusal);
    assert_eq!(actual_err.refusal_detail(), None);
    assert_eq!(
        actual_err.downcast_member_source::<OsClockError>(),
        Some(&expected)
    );
} // invoke_maps_post_sample_timestamp_encode_refusal_to_os_clock_value_refusal
