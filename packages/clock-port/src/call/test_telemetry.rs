//! Unit tests using `telemetry_capture::capture::arm` to prove `CLOCK_CALL_SPAN_NAME` fields, zero span-guard retention across `.await`, and structured `INFO` outcome events.

use std::collections::{BTreeMap, BTreeSet};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};
use tracing::Level;

use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    ClockRequestProductOverrides, ClockRequestView, ClockStagePlanParamsOverrides,
    ClockTimestampForm, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_clock_request_product, build_clock_stage_plan_params, build_retry_backoff_bounds,
};
use crate::port::ClockInvocationEnvelope;

use super::call_clock;
use super::interface::CLOCK_CALL_SPAN_NAME;
use super::mock::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_wired_clock_member,
};
use super::test::TestCohesiveClockPort;

/// Covers: XA-06@v2, XA-10@v2, BRANCH-CALL-CLOCK-SUCCESS@v2
/// Contract: call_clock attaches CLOCK_CALL_SPAN_NAME via tracing::Instrument::instrument so zero span guard is retained across .await, encodes (run_key, stage_id, member_id) in lowercase hex and canonical .name() spellings, and emits a structured INFO outcome event carrying duration_micros and canonical form descriptors.
/// Arrange: cohesive OsClock member, SagaCompensation StageIdempotencyKey ([0xAB; 32], [0xCD; 64], 1_700_000_055_000), multi-poll XA-10 RetryBackoffWait(250, 10_000, 6) request at attempt 1 with 25 ms jitter (wait 525 ms), and ArmCaptureParams targeting "clock_port::call" with max_records 4.
/// Act: arm telemetry_capture::capture::arm directly, create the CallClockFuture and snapshot before polling, poll once to Poll::Pending and snapshot mid-suspension, poll a second time to Poll::Ready(Ok(_)), and finish the CaptureGuard.
/// Assert: pre-poll snapshot has 1 span with enter_count 0, exit_count 0, zero events, and no active span; mid-suspension poll 1 returns Pending with enter_count 1, exit_count 1, zero events, and no active span; completion poll 2 returns Ok(RetryWindowCompleted) with no active span, 1 INFO span on "clock_port::call" named "clock_port.call" (enter_count 2, exit_count 2) carrying exact lowercase-hex and canonical (run_key, stage_id, member_id), and 1 INFO event on "clock_port::call" parented to that span carrying u64-parseable duration_micros and canonical requested_form and output_form descriptors.
#[test]
fn call_clock_emits_info_outcome_inside_non_guard_retaining_clock_call_span() {
    // Arrange
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(250_u64),
        max_ceiling_millis: Some(10_000_u64),
        max_attempts: Some(6_u32),
    });
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
    let declaration = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
        accepted_request_forms: Some(BTreeSet::from([retry_form])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(TestCohesiveClockPort::new(
                    declaration.clone(),
                    1_700_000_020_000_u64,
                    50_000_u64,
                    5_000_u64,
                    None,
                )),
                WiredClockMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let params = build_call_clock_params(CallClockParamsOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        plan_params: Some(build_clock_stage_plan_params(
            ClockStagePlanParamsOverrides {
                required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                requested_form: Some(retry_form),
            },
        )),
    });
    let payload = build_call_clock_payload(CallClockPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                issued_at_unix_millis: Some(1_700_000_055_000_u64),
            },
        )),
        envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
            ClockRequestProductOverrides {
                form: Some(retry_form),
                view: Some(ClockRequestView::RetryBackoffWait {
                    attempt_index: 1_u32,
                    jitter_millis: 25_u64,
                    computed_wait_millis: 525_u64,
                }),
            },
        ))),
    });
    let capture_params = ArmCaptureParams {
        targets: vec!["clock_port::call".to_owned()],
        max_records: 4_usize,
    };

    // Act
    let guard = arm(capture_params);
    let mut future = call_clock(&deps, params, payload);
    let pre_poll_snap = guard.snapshot();
    let pre_poll_span_none = tracing::Span::current().is_none();
    let mut context = Context::from_waker(Waker::noop());
    let first_poll = future.as_mut().poll(&mut context);
    let pending_snap = guard.snapshot();
    let pending_span_none = tracing::Span::current().is_none();
    let second_poll = future.as_mut().poll(&mut context);
    let after_span_none = tracing::Span::current().is_none();
    let final_snap = guard.finish();

    // Assert
    assert_eq!(pre_poll_snap.spans.len(), 1_usize);
    assert_eq!(pre_poll_snap.spans[0].enter_count, 0_u64);
    assert_eq!(pre_poll_snap.spans[0].exit_count, 0_u64);
    assert!(pre_poll_snap.events.is_empty());
    assert!(pre_poll_span_none);

    assert!(matches!(first_poll, Poll::Pending));
    assert_eq!(pending_snap.spans.len(), 1_usize);
    assert_eq!(pending_snap.spans[0].enter_count, 1_u64);
    assert_eq!(pending_snap.spans[0].exit_count, 1_u64);
    assert!(pending_snap.events.is_empty());
    assert!(pending_span_none);

    let emitted_product = match second_poll {
        Poll::Ready(Ok(product)) => product,
        Poll::Ready(Err(err)) => panic!("expected retry success, got {err}"),
        Poll::Pending => panic!("expected Ready on second poll"),
    };
    assert_eq!(
        emitted_product.form(),
        ClockTimestampForm::RetryWindowCompleted(retry_bounds)
    );
    assert!(after_span_none);
    assert_eq!(final_snap.spans.len(), 1_usize);
    let final_span = &final_snap.spans[0];
    assert_eq!(final_span.target, "clock_port::call");
    assert_eq!(final_span.name, CLOCK_CALL_SPAN_NAME);
    assert_eq!(final_span.name, "clock_port.call");
    assert_eq!(final_span.level, Level::INFO);
    assert_eq!(final_span.enter_count, 2_u64);
    assert_eq!(final_span.exit_count, 2_u64);
    assert_eq!(
        final_span.field("run_key"),
        Some(&*format!(
            "saga_compensation:{}:1700000055000",
            "ab".repeat(CORRELATION_ID_BYTE_LENGTH)
        ))
    );
    assert_eq!(
        final_span.field("stage_id"),
        Some(&*"cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH))
    );
    assert_eq!(final_span.field("member_id"), Some("os_clock"));

    assert_eq!(final_snap.events.len(), 1_usize);
    let event = &final_snap.events[0];
    assert_eq!(event.target, "clock_port::call");
    assert_eq!(event.level, Level::INFO);
    assert_eq!(event.parent_span_id, Some(final_span.id));
    assert!(
        event
            .field("duration_micros")
            .and_then(|raw| raw.parse::<u64>().ok())
            .is_some()
    );
    assert_eq!(
        event.field("requested_form"),
        Some("retry_backoff_wait(base_delay_millis=250,max_ceiling_millis=10000,max_attempts=6)")
    );
    assert_eq!(
        event.field("output_form"),
        Some(
            "retry_window_completed(base_delay_millis=250,max_ceiling_millis=10000,max_attempts=6)"
        )
    );
} // call_clock_emits_info_outcome_inside_non_guard_retaining_clock_call_span
