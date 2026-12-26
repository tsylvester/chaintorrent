//! Unit tests proving `<ClockPortSubstitute as IClockPort>::read` healthy wall-clock, monotonic, and `XA-06` freshness operations, and `<ClockPortSubstitute as IClockPort>::wait_retry` instantaneous `XA-10` retry-backoff waits.

use std::collections::BTreeMap;

use crate::call::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_wired_clock_member, read_clock,
};
use crate::declaration::{
    ClockFreshnessVerdict, ClockIdentifier, ClockRequestForm, ClockRequestProductOverrides,
    ClockRequestView, ClockStagePlanParamsOverrides, ClockTimestampForm, ClockTimestampView,
    FreshnessEvaluationOverrides, FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides,
    build_clock_request_product, build_clock_stage_plan_params, build_freshness_evaluation,
    build_freshness_window_bounds, build_retry_backoff_bounds,
};
use crate::port::{
    ClockInvocationEnvelope, ClockPortParamsOverrides, ClockPortPayloadOverrides, IClockPort,
    build_clock_port_params, build_clock_port_payload,
};

use super::interface::{
    DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS, DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
};
use super::mock::{
    AdvanceSubstituteClockParamsOverrides, ClockPortSubstituteConstructorParamsOverrides,
    ClockSubstituteSnapshotOverrides, RegressSubstituteWallClockParamsOverrides,
    build_advance_substitute_clock_params, build_clock_port_substitute,
    build_clock_substitute_snapshot, build_regress_substitute_wall_clock_params,
};
use super::test::poll_ready;

/// Covers: XA-06@v3, BRANCH-SUBSTITUTE-READ-WALL-CLOCK-SAMPLE, BRANCH-SUBSTITUTE-READ-MONOTONIC-SAMPLE
/// Contract: WallClockSample and MonotonicSample emit canonical V1 products synchronously at current readings and then advance both clocks by auto_step_millis.
/// Arrange: ClockPortSubstitute with auto_step_millis 50 wired into CallClockDeps, plus WallClockSample and MonotonicSample call inputs.
/// Act: dispatch WallClockSample then MonotonicSample synchronously through read_clock and decode both emitted products.
/// Assert: WallClockSample decodes to initial wall time, MonotonicSample decodes to initial monotonic time + 50 ms, and final snapshot shows both clocks advanced by 100 ms with invocation_count 2.
#[test]
fn read_samples_wall_clock_and_monotonic_readings_and_applies_auto_step() {
    // Arrange
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        auto_step_millis: Some(50_u64),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let declaration = substitute.declaration().clone();
    let deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(substitute.clone()),
                WiredClockMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let wall_params = build_call_clock_params(CallClockParamsOverrides::default());
    let wall_payload = build_call_clock_payload(CallClockPayloadOverrides::default());
    let mono_params = build_call_clock_params(CallClockParamsOverrides {
        identifier: None,
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: None,
                requested_form: Some(ClockRequestForm::MonotonicSample),
            },
        )),
    });
    let mono_payload = build_call_clock_payload(CallClockPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
            ClockRequestProductOverrides {
                form: Some(ClockRequestForm::MonotonicSample),
                view: None,
            },
        ))),
    });

    // Act
    let wall_product = read_clock(&deps, wall_params, wall_payload).expect("wall sample succeeds");
    let mono_product = read_clock(&deps, mono_params, mono_payload).expect("mono sample succeeds");
    let wall_view = wall_product
        .decode_receipt(ClockTimestampForm::WallClock)
        .expect("wall receipt decodes");
    let mono_view = mono_product
        .decode_receipt(ClockTimestampForm::Monotonic)
        .expect("mono receipt decodes");
    let snapshot = substitute.snapshot();

    // Assert
    assert_eq!(
        wall_view,
        ClockTimestampView::WallClock {
            unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
        }
    );
    assert_eq!(
        mono_view,
        ClockTimestampView::Monotonic {
            monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 50_u64,
        }
    );
    assert_eq!(
        snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            current_wall_unix_millis: Some(DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS + 100_u64),
            current_monotonic_millis: Some(DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 100_u64),
            auto_step_millis: Some(50_u64),
            invocation_count: Some(2_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // invoke_samples_wall_clock_and_monotonic_readings_and_applies_auto_step

/// Covers: XA-06@v3, BRANCH-SUBSTITUTE-READ-FRESHNESS-WINDOW-CHECK
/// Contract: FreshnessWindowCheck evaluates XA-06 freshness synchronously against current_wall_unix_millis when require_nonzero_unix_anchor is true and against current_monotonic_millis when false across FreshWithinWindow, StalePastWindow, and ClockRegressionDetected transitions.
/// Arrange: stationary ClockPortSubstitute with default 60_000 ms FreshnessWindowBounds, a wall-anchor request at initial wall time, a 60_001 ms forward step, a 60_500 ms backward wall regression, and a 0 ms monotonic-anchor request.
/// Act: evaluate wall freshness before step, after 60_001 ms forward step, after 60_500 ms backward wall regression, and monotonic freshness against anchor 0 ms via IClockPort::read.
/// Assert: verdicts equal FreshWithinWindow (delta 0), StalePastWindow (delta 60_001), ClockRegressionDetected (delta 499), and StalePastWindow (delta 70_001 against monotonic 70_001 ms).
#[test]
fn read_evaluates_freshness_window_checks_across_wall_and_monotonic_anchors() {
    // Arrange
    let substitute =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides::default());
    let bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides::default());
    let form = ClockRequestForm::FreshnessWindowCheck(bounds);
    let output_form = ClockTimestampForm::FreshnessEvaluated(bounds);
    let params = build_clock_port_params(ClockPortParamsOverrides {
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: None,
                requested_form: Some(form),
            },
        )),
    });
    let wall_payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
            ClockRequestProductOverrides {
                form: Some(form),
                view: Some(ClockRequestView::FreshnessWindowCheck {
                    anchor_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
                    require_nonzero_unix_anchor: true,
                }),
            },
        ))),
    });
    let mono_payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
            ClockRequestProductOverrides {
                form: Some(form),
                view: Some(ClockRequestView::FreshnessWindowCheck {
                    anchor_millis: 0_u64,
                    require_nonzero_unix_anchor: false,
                }),
            },
        ))),
    });

    // Act
    let fresh_view = substitute
        .read(params, wall_payload.clone())
        .expect("fresh check succeeds")
        .decode_receipt(output_form)
        .expect("fresh receipt decodes");
    substitute
        .advance_clock(build_advance_substitute_clock_params(
            AdvanceSubstituteClockParamsOverrides {
                wall_delta_millis: Some(60_001_u64),
                monotonic_delta_millis: Some(60_001_u64),
            },
        ))
        .expect("advance succeeds");
    let stale_view = substitute
        .read(params, wall_payload.clone())
        .expect("stale check succeeds")
        .decode_receipt(output_form)
        .expect("stale receipt decodes");
    substitute
        .regress_wall_clock(build_regress_substitute_wall_clock_params(
            RegressSubstituteWallClockParamsOverrides {
                backward_delta_millis: Some(60_500_u64),
            },
        ))
        .expect("regress succeeds");
    let regressed_view = substitute
        .read(params, wall_payload)
        .expect("regressed check succeeds")
        .decode_receipt(output_form)
        .expect("regressed receipt decodes");
    let mono_view = substitute
        .read(params, mono_payload)
        .expect("monotonic check succeeds")
        .decode_receipt(output_form)
        .expect("monotonic receipt decodes");

    // Assert
    assert_eq!(
        fresh_view,
        ClockTimestampView::FreshnessEvaluated {
            anchor_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
            evaluated_unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
            evaluated_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
            require_nonzero_unix_anchor: true,
            evaluation: build_freshness_evaluation(FreshnessEvaluationOverrides {
                verdict: Some(ClockFreshnessVerdict::FreshWithinWindow),
                delta_millis: Some(0_u64),
            }),
        }
    );
    assert_eq!(
        stale_view,
        ClockTimestampView::FreshnessEvaluated {
            anchor_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
            evaluated_unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS + 60_001_u64,
            evaluated_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 60_001_u64,
            require_nonzero_unix_anchor: true,
            evaluation: build_freshness_evaluation(FreshnessEvaluationOverrides {
                verdict: Some(ClockFreshnessVerdict::StalePastWindow),
                delta_millis: Some(60_001_u64),
            }),
        }
    );
    assert_eq!(
        regressed_view,
        ClockTimestampView::FreshnessEvaluated {
            anchor_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
            evaluated_unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS - 499_u64,
            evaluated_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 60_001_u64,
            require_nonzero_unix_anchor: true,
            evaluation: build_freshness_evaluation(FreshnessEvaluationOverrides {
                verdict: Some(ClockFreshnessVerdict::ClockRegressionDetected),
                delta_millis: Some(499_u64),
            }),
        }
    );
    assert_eq!(
        mono_view,
        ClockTimestampView::FreshnessEvaluated {
            anchor_millis: 0_u64,
            evaluated_unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS - 499_u64,
            evaluated_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 60_001_u64,
            require_nonzero_unix_anchor: false,
            evaluation: build_freshness_evaluation(FreshnessEvaluationOverrides {
                verdict: Some(ClockFreshnessVerdict::StalePastWindow),
                delta_millis: Some(DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 60_001_u64),
            }),
        }
    );
} // invoke_evaluates_freshness_window_checks_across_wall_and_monotonic_anchors

/// Covers: XA-10@v3, BRANCH-SUBSTITUTE-WAIT-RETRY-BACKOFF-COMPLETED
/// Contract: RetryBackoffWait via wait_retry advances monotonic time instantaneously by computed_wait_millis (+ auto_step_millis), advances wall-clock time by computed_wait_millis only when couple_retry_wait_to_wall_clock is true (+ auto_step_millis), and updates accumulated_retry_wait_millis.
/// Arrange: two ClockPortSubstitute instances with auto_step_millis 20 — one with couple_retry_wait_to_wall_clock true and one with false — and a 250 ms RetryBackoffWait invocation.
/// Act: invoke wait_retry on both substitutes and decode both RetryWindowCompleted products alongside both snapshots.
/// Assert: both emit RetryWindowCompleted { started: 10_000, completed: 10_250, waited: 250 } and reach monotonic 10_270 ms with accumulated_retry_wait_millis 250, while coupled wall-clock reaches initial + 270 ms and uncoupled wall-clock reaches initial + 20 ms.
#[test]
fn wait_retry_executes_retry_backoff_wait_with_coupled_and_uncoupled_wall_clock() {
    // Arrange
    let coupled = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        auto_step_millis: Some(20_u64),
        couple_retry_wait_to_wall_clock: Some(true),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let uncoupled = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        auto_step_millis: Some(20_u64),
        couple_retry_wait_to_wall_clock: Some(false),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let form = ClockRequestForm::RetryBackoffWait(bounds);
    let output_form = ClockTimestampForm::RetryWindowCompleted(bounds);
    let params = build_clock_port_params(ClockPortParamsOverrides {
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: None,
                requested_form: Some(form),
            },
        )),
    });
    let payload = build_clock_port_payload(ClockPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
            ClockRequestProductOverrides {
                form: Some(form),
                view: None,
            },
        ))),
    });

    // Act
    let coupled_view = poll_ready(coupled.wait_retry(params, payload.clone()))
        .expect("coupled retry succeeds")
        .decode_receipt(output_form)
        .expect("coupled retry decodes");
    let uncoupled_view = poll_ready(uncoupled.wait_retry(params, payload))
        .expect("uncoupled retry succeeds")
        .decode_receipt(output_form)
        .expect("uncoupled retry decodes");
    let coupled_snapshot = coupled.snapshot();
    let uncoupled_snapshot = uncoupled.snapshot();

    // Assert
    let expected_view = ClockTimestampView::RetryWindowCompleted {
        started_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
        completed_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 250_u64,
        waited_millis: 250_u64,
    };
    assert_eq!(coupled_view, expected_view);
    assert_eq!(uncoupled_view, expected_view);
    assert_eq!(
        coupled_snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            current_wall_unix_millis: Some(DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS + 270_u64),
            current_monotonic_millis: Some(DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 270_u64),
            auto_step_millis: Some(20_u64),
            couple_retry_wait_to_wall_clock: Some(true),
            invocation_count: Some(1_u64),
            accumulated_retry_wait_millis: Some(250_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
    assert_eq!(
        uncoupled_snapshot,
        build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
            current_wall_unix_millis: Some(DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS + 20_u64),
            current_monotonic_millis: Some(DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 270_u64),
            auto_step_millis: Some(20_u64),
            couple_retry_wait_to_wall_clock: Some(false),
            invocation_count: Some(1_u64),
            accumulated_retry_wait_millis: Some(250_u64),
            ..ClockSubstituteSnapshotOverrides::default()
        })
    );
} // invoke_executes_retry_backoff_wait_with_coupled_and_uncoupled_wall_clock
