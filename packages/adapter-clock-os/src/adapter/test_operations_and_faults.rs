//! Unit tests proving positive clock/timer operations, cancellation safety, and call-deadline enforcement for [`super`].

#![allow(clippy::expect_used)]

use std::task::{Context, Poll, Waker};
use std::time::Duration;

use clock_port::declaration::{
    ClockAuthorityScope, ClockFreshnessVerdict, ClockOperationKind, ClockRequestForm,
    ClockRequestProductOverrides, ClockRequestView, ClockStagePlanParamsOverrides,
    ClockTimestampForm, ClockTimestampView, FreshnessEvaluationOverrides,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_request_product,
    build_clock_stage_plan_params, build_freshness_evaluation, build_freshness_window_bounds,
    build_retry_backoff_bounds,
};
use clock_port::error::ClockDisposition;
use clock_port::port::{
    ClockInvocationEnvelope, ClockPortParamsOverrides, ClockPortPayloadOverrides, IClockPort,
    build_clock_port_params, build_clock_port_payload,
};

use crate::declaration::{
    OS_CLOCK_MAX_REPRESENTABLE_MILLIS, OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS,
    OsClockDeclarationOverrides, build_os_clock_declaration,
};
use crate::error::{
    OsClockError, OsClockErrorConstructorParamsOverrides, OsClockErrorDetail, build_os_clock_error,
};
use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, OsClockSettingsOverrides, build_os_clock_settings,
};

use super::interface::{InternalClockBackend, OsClockAdapter};
use super::mock::{
    OsClockAdapterConstructorParamsOverrides, build_os_clock_adapter,
    build_os_clock_adapter_constructor_params,
};
use super::test::build_paused_runtime;

/// Covers: XA-06@v3, BRANCH-OS-CLOCK-READ-WALL-CLOCK-SAMPLE, BRANCH-OS-CLOCK-READ-MONOTONIC-SAMPLE
/// Contract: WallClockSample and MonotonicSample sample the OS wall-clock and monotonic clocks synchronously within representable bounds and encode ClockTimestampProducts that decode under their forms.
/// Arrange: four-form live OsClockAdapter inside a paused Tokio runtime plus WallClockSample and MonotonicSample requests.
/// Act: call read for WallClockSample, call read for MonotonicSample, advance Tokio virtual time by 250 ms, and call read for MonotonicSample a second time.
/// Assert: all three calls succeed and decode under their forms; WallClockSample emits unix_millis in OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS, and the MonotonicSample readings are monotonic_millis 0 and then 250.
#[test]
fn read_samples_wall_clock_and_monotonic_timestamps_within_bounds() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        ..Default::default()
    });

    // Act
    let (wall_view, first_mono_view, second_mono_view) = runtime.block_on(async {
        let adapter = build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides {
            settings: Some(settings),
            declaration: Some(declaration),
        });
        let wall_product = adapter
            .read(
                build_clock_port_params(ClockPortParamsOverrides::default()),
                build_clock_port_payload(ClockPortPayloadOverrides::default()),
            )
            .expect("live WallClockSample succeeds");
        let first_mono = adapter
            .read(
                build_clock_port_params(ClockPortParamsOverrides {
                    plan_params: Some(build_clock_stage_plan_params(
                        ClockStagePlanParamsOverrides {
                            requested_form: Some(ClockRequestForm::MonotonicSample),
                            ..Default::default()
                        },
                    )),
                }),
                build_clock_port_payload(ClockPortPayloadOverrides {
                    envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                        ClockRequestProductOverrides {
                            form: Some(ClockRequestForm::MonotonicSample),
                            view: Some(ClockRequestView::MonotonicSample),
                        },
                    ))),
                    ..Default::default()
                }),
            )
            .expect("first MonotonicSample succeeds");
        tokio::time::advance(Duration::from_millis(250_u64)).await;
        let second_mono = adapter
            .read(
                build_clock_port_params(ClockPortParamsOverrides {
                    plan_params: Some(build_clock_stage_plan_params(
                        ClockStagePlanParamsOverrides {
                            requested_form: Some(ClockRequestForm::MonotonicSample),
                            ..Default::default()
                        },
                    )),
                }),
                build_clock_port_payload(ClockPortPayloadOverrides {
                    envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                        ClockRequestProductOverrides {
                            form: Some(ClockRequestForm::MonotonicSample),
                            view: Some(ClockRequestView::MonotonicSample),
                        },
                    ))),
                    ..Default::default()
                }),
            )
            .expect("second MonotonicSample succeeds");
        (
            wall_product
                .decode_receipt(ClockTimestampForm::WallClock)
                .expect("wall receipt decodes"),
            first_mono
                .decode_receipt(ClockTimestampForm::Monotonic)
                .expect("first monotonic receipt decodes"),
            second_mono
                .decode_receipt(ClockTimestampForm::Monotonic)
                .expect("second monotonic receipt decodes"),
        )
    });

    // Assert
    let ClockTimestampView::WallClock { unix_millis } = wall_view else {
        unreachable!("decoded WallClock view");
    };
    assert!(unix_millis >= OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS);
    assert!(unix_millis <= OS_CLOCK_MAX_REPRESENTABLE_MILLIS);
    assert_eq!(
        first_mono_view,
        ClockTimestampView::Monotonic {
            monotonic_millis: 0_u64,
        }
    );
    assert_eq!(
        second_mono_view,
        ClockTimestampView::Monotonic {
            monotonic_millis: 250_u64,
        }
    );
} // read_samples_wall_clock_and_monotonic_timestamps_within_bounds

/// Covers: XA-06@v3, BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK
/// Contract: FreshnessWindowCheck samples both wall-clock and monotonic readings synchronously, selects wall-clock when require_nonzero_unix_anchor is true and monotonic when false, and classifies FreshWithinWindow, StalePastWindow, and ClockRegressionDetected.
/// Arrange: four-form adapter with FixedReadings { wall_unix_millis: 1_700_000_060_000, monotonic_millis: 80_000 } and FreshnessWindowBounds (60_000 ms window) across six cases covering all three verdicts in both domains.
/// Act: invoke read for FreshnessWindowCheck across all six cases.
/// Assert: every call succeeds and each emitted ClockTimestampProduct decodes to FreshnessEvaluated carrying the request's anchor_millis and require_nonzero_unix_anchor, both sampled readings, and the exact expected verdict and delta_millis.
#[test]
fn read_evaluates_freshness_window_across_wall_and_monotonic_domains() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        ..Default::default()
    });
    let bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides::default());
    let form = ClockRequestForm::FreshnessWindowCheck(bounds);
    let wall_now = 1_700_000_060_000_u64;
    let mono_now = 80_000_u64;
    let cases = [
        (
            "wall fresh within window (BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK)",
            wall_now.saturating_sub(60_000_u64),
            true,
            ClockFreshnessVerdict::FreshWithinWindow,
            60_000_u64,
        ),
        (
            "wall stale past window (BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK)",
            wall_now.saturating_sub(60_001_u64),
            true,
            ClockFreshnessVerdict::StalePastWindow,
            60_001_u64,
        ),
        (
            "wall clock regression (BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK)",
            wall_now.saturating_add(500_u64),
            true,
            ClockFreshnessVerdict::ClockRegressionDetected,
            500_u64,
        ),
        (
            "monotonic fresh within window (BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK)",
            mono_now.saturating_sub(1_000_u64),
            false,
            ClockFreshnessVerdict::FreshWithinWindow,
            1_000_u64,
        ),
        (
            "monotonic stale past window (BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK)",
            mono_now.saturating_sub(60_001_u64),
            false,
            ClockFreshnessVerdict::StalePastWindow,
            60_001_u64,
        ),
        (
            "monotonic clock regression (BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK)",
            mono_now.saturating_add(250_u64),
            false,
            ClockFreshnessVerdict::ClockRegressionDetected,
            250_u64,
        ),
    ];

    runtime.block_on(async {
        let adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration),
            }),
            InternalClockBackend::FixedReadings {
                wall_unix_millis: wall_now,
                monotonic_millis: mono_now,
            },
        )
        .expect("matching settings and declaration construct adapter");
        for (case_name, anchor_millis, require_nonzero_unix_anchor, verdict, delta_millis) in cases
        {
            // Act
            let product = adapter
                .read(
                    build_clock_port_params(ClockPortParamsOverrides {
                        plan_params: Some(build_clock_stage_plan_params(
                            ClockStagePlanParamsOverrides {
                                required_authority_scope: None,
                                requested_form: Some(form),
                            },
                        )),
                    }),
                    build_clock_port_payload(ClockPortPayloadOverrides {
                        idempotency_key: None,
                        envelope: Some(ClockInvocationEnvelope::Fresh(
                            build_clock_request_product(ClockRequestProductOverrides {
                                form: Some(form),
                                view: Some(ClockRequestView::FreshnessWindowCheck {
                                    anchor_millis,
                                    require_nonzero_unix_anchor,
                                }),
                            }),
                        )),
                    }),
                )
                .expect("freshness check succeeds");
            let decoded = product
                .decode_receipt(ClockTimestampForm::FreshnessEvaluated(bounds))
                .expect("freshness receipt decodes");

            // Assert
            assert_eq!(
                decoded,
                ClockTimestampView::FreshnessEvaluated {
                    anchor_millis,
                    evaluated_unix_millis: wall_now,
                    evaluated_monotonic_millis: mono_now,
                    require_nonzero_unix_anchor,
                    evaluation: build_freshness_evaluation(FreshnessEvaluationOverrides {
                        verdict: Some(verdict),
                        delta_millis: Some(delta_millis),
                    }),
                },
                "{case_name}"
            );
        }
    });
} // read_evaluates_freshness_window_across_wall_and_monotonic_domains

/// Covers: XA-10@v3, BRANCH-OS-CLOCK-WAIT-RETRY-SUCCESS
/// Contract: a RetryBackoffWait whose computed wait equals call_deadline_millis succeeds without reporting an under-slept completion, with a fractional sub-millisecond offset elapsed before invocation.
/// Arrange: four-form live OsClockAdapter with call_deadline_millis = 1_050 ms under Tokio's paused virtual clock advanced by 750 microseconds before invocation, and a 1_050 ms RetryBackoffWait request (attempt 2, jitter 50 ms).
/// Act: invoke wait_retry at exact deadline equality inside the paused Tokio runtime.
/// Assert: resolves to RetryWindowCompleted with started_monotonic_millis == 0, completed_monotonic_millis >= 1_050, and waited_millis == 1_050.
#[test]
fn wait_retry_completes_retry_backoff_wait_at_exact_call_deadline_with_submillis_offset() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(1_050_u64),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        ..Default::default()
    });
    let bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let form = ClockRequestForm::RetryBackoffWait(bounds);

    // Act
    let decoded = runtime.block_on(async {
        let adapter = build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides {
            settings: Some(settings),
            declaration: Some(declaration),
        });
        tokio::time::advance(Duration::from_micros(750_u64)).await;
        let product = adapter
            .wait_retry(
                build_clock_port_params(ClockPortParamsOverrides {
                    plan_params: Some(build_clock_stage_plan_params(
                        ClockStagePlanParamsOverrides {
                            requested_form: Some(form),
                            ..Default::default()
                        },
                    )),
                }),
                build_clock_port_payload(ClockPortPayloadOverrides {
                    envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                        ClockRequestProductOverrides {
                            form: Some(form),
                            view: Some(ClockRequestView::RetryBackoffWait {
                                attempt_index: 2_u32,
                                jitter_millis: 50_u64,
                                computed_wait_millis: 1_050_u64,
                            }),
                        },
                    ))),
                    ..Default::default()
                }),
            )
            .await
            .expect("retry wait at exact call_deadline_millis succeeds");
        product
            .decode_receipt(ClockTimestampForm::RetryWindowCompleted(bounds))
            .expect("retry completion receipt decodes")
    });

    // Assert
    let ClockTimestampView::RetryWindowCompleted {
        started_monotonic_millis,
        completed_monotonic_millis,
        waited_millis,
    } = decoded
    else {
        unreachable!("decoded RetryWindowCompleted view");
    };
    assert_eq!(started_monotonic_millis, 0_u64);
    assert_eq!(waited_millis, 1_050_u64);
    assert!(completed_monotonic_millis >= 1_050_u64);
} // wait_retry_completes_retry_backoff_wait_at_exact_call_deadline_with_submillis_offset

/// Covers: XA-10@v3, BRANCH-OS-CLOCK-WAIT-RETRY-CALL-DEADLINE-EXCEEDED
/// Contract: exceeding call_deadline_millis on RetryBackoffWait fails closed with PreEffectFailure recovering CallDeadlineExceeded { operation: RetryBackoffWait, deadline_millis }.
/// Arrange: live adapter with call_deadline_millis = 500 ms receiving a 1_050 ms RetryBackoffWait request inside a paused Tokio runtime.
/// Act: invoke wait_retry on the adapter.
/// Assert: returns the expected whole ClockError with PreEffectFailure, refusal_detail() None, and downcast_member_source::<OsClockError>() equal to CallDeadlineExceeded { operation: RetryBackoffWait, deadline_millis: 500 }.
#[test]
fn wait_retry_refuses_call_deadline_exceeded_as_pre_effect_failure() {
    // Arrange
    let runtime = build_paused_runtime();
    let retry_settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(500_u64),
    });
    let retry_declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(retry_settings),
        ..Default::default()
    });
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);

    // Act
    let retry_err = runtime.block_on(async {
        let live_adapter = build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides {
            settings: Some(retry_settings),
            declaration: Some(retry_declaration),
        });
        live_adapter
            .wait_retry(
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
                                attempt_index: 2_u32,
                                jitter_millis: 50_u64,
                                computed_wait_millis: 1_050_u64,
                            }),
                        },
                    ))),
                }),
            )
            .await
            .expect_err("wait exceeding call_deadline_millis must fail")
    });

    // Assert
    let expected_retry = build_os_clock_error(OsClockErrorConstructorParamsOverrides {
        detail: Some(OsClockErrorDetail::CallDeadlineExceeded {
            operation: ClockOperationKind::RetryBackoffWait,
            deadline_millis: 500_u64,
        }),
    });
    assert_eq!(retry_err, expected_retry.into_clock_error());
    assert_eq!(retry_err.disposition(), ClockDisposition::PreEffectFailure);
    assert_eq!(retry_err.refusal_detail(), None);
    assert_eq!(
        retry_err.downcast_member_source::<OsClockError>(),
        Some(&expected_retry)
    );
} // wait_retry_refuses_call_deadline_exceeded_as_pre_effect_failure

/// Covers: XA-10@v3, BRANCH-OS-CLOCK-WAIT-RETRY-CANCELLED-ON-DROP
/// Contract: dropping an unpolled or pending RetryBackoffWait ClockCallFuture cancels cleanly with zero pre-poll mutation and leaves the adapter serving a later MonotonicSample on an unadvanced paused clock.
/// Arrange: live adapter with one unpolled RetryBackoffWait future dropped immediately and a second 1_050 ms RetryBackoffWait future polled once and dropped before timer expiry.
/// Act: create and drop an unpolled wait_retry future, poll a second wait_retry future once (observing Poll::Pending), drop it, and run a subsequent synchronous MonotonicSample read.
/// Assert: the polled future yields Pending, and the MonotonicSample read after both drops succeeds, decodes under the Monotonic form, and reads monotonic_millis == 0.
#[test]
fn wait_retry_is_cancel_safe_on_unpolled_and_pending_drop() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        ..Default::default()
    });
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);

    // Act
    let (was_pending, post_drop_mono) = runtime.block_on(async {
        let live_adapter = build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides {
            settings: Some(settings),
            declaration: Some(declaration),
        });
        let unpolled_future = live_adapter.wait_retry(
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
                            attempt_index: 2_u32,
                            jitter_millis: 50_u64,
                            computed_wait_millis: 1_050_u64,
                        }),
                    },
                ))),
            }),
        );
        drop(unpolled_future);

        let mut pending_future = live_adapter.wait_retry(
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
                            attempt_index: 2_u32,
                            jitter_millis: 50_u64,
                            computed_wait_millis: 1_050_u64,
                        }),
                    },
                ))),
            }),
        );
        let mut cx = Context::from_waker(Waker::noop());
        let first_poll = pending_future.as_mut().poll(&mut cx);
        let pending = matches!(first_poll, Poll::Pending);
        drop(pending_future);

        let after_drop = live_adapter
            .read(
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
            .expect("adapter remains healthy after dropping unpolled and pending retry waits")
            .decode_receipt(ClockTimestampForm::Monotonic)
            .expect("monotonic receipt decodes");
        (pending, after_drop)
    });

    // Assert
    assert!(was_pending);
    assert_eq!(
        post_drop_mono,
        ClockTimestampView::Monotonic {
            monotonic_millis: 0_u64,
        }
    );
} // wait_retry_is_cancel_safe_on_unpolled_and_pending_drop
