//! Unit tests proving direct `tracing` span attachment (`OS_CLOCK_ADAPTER_SPAN_NAME`), zero span-guard retention across `.await`, outcome events, setting-named deadline events, and `XA-10` retry-wait events via `telemetry_capture::capture::arm` for [`super`].

#![allow(clippy::expect_used)]

use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockRequestForm, ClockRequestProductOverrides, ClockRequestView,
    ClockStagePlanParamsOverrides, RetryBackoffBoundsOverrides, build_clock_request_product,
    build_clock_stage_plan_params, build_retry_backoff_bounds,
};
use clock_port::port::{
    ClockInvocationEnvelope, ClockPortParamsOverrides, ClockPortPayloadOverrides, IClockPort,
    build_clock_port_params, build_clock_port_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};
use tracing::Level;

use crate::declaration::{OsClockDeclarationOverrides, build_os_clock_declaration};
use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, OsClockSettingKey, OsClockSettingsOverrides, build_os_clock_settings,
};

use super::interface::{InternalClockBackend, OS_CLOCK_ADAPTER_SPAN_NAME, OsClockAdapter};
use super::mock::{
    OsClockAdapterConstructorParamsOverrides, build_os_clock_adapter,
    build_os_clock_adapter_constructor_params,
};
use super::test::build_paused_runtime;

const ADAPTER_CAPTURE_TARGET: &str = "adapter_clock_os::adapter";
const ADAPTER_CAPTURE_MAX_RECORDS: usize = 16_usize;

/// Covers: XA-10, BRANCH-OS-CLOCK-INVOKE-RETRY-BACKOFF-WAIT
/// Contract: invoke attaches OS_CLOCK_ADAPTER_SPAN_NAME carrying secret-free (run_key, stage_id, member_id), holds zero span guard across .await, and emits retry-wait and outcome INFO events naming call_deadline_millis, attempt_index, waited_millis, max_ceiling_millis, and at_ceiling.
/// Arrange: four-form live OsClockAdapter under Tokio's paused virtual clock, a StageIdempotencyKey with known correlation/digest/issued_at, and a RetryBackoffWait reaching max_ceiling_millis (30_000 ms).
/// Act: arm telemetry_capture::capture::arm, poll the RetryBackoffWait future once (verifying enter_count == exit_count while pending), await completion, and finish capture.
/// Assert: span name equals "adapter_clock_os.invoke", fields match expected hex run_key/stage_id and member_id "os_clock", enter_count == exit_count while pending and after completion, and INFO events carry retry-wait and outcome fields under that parent span.
#[test]
fn invoke_emits_span_zero_guard_across_await_and_retry_info_events() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(30_000_u64),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });
    let bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let form = ClockRequestForm::RetryBackoffWait(bounds);
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        correlation_id: Some([0x0A_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0xB1_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_123_u64),
    });

    // Act
    let capture = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![ADAPTER_CAPTURE_TARGET.to_owned()]),
        max_records: Some(ADAPTER_CAPTURE_MAX_RECORDS),
    }));
    let mid_wait_spans = runtime.block_on(async {
        let adapter = build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides {
            settings: Some(settings),
            declaration: Some(declaration),
        });
        let mut fut = adapter.invoke(
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(form),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: Some(key),
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(form),
                        view: Some(ClockRequestView::RetryBackoffWait {
                            attempt_index: 7_u32,
                            jitter_millis: 0_u64,
                            computed_wait_millis: 30_000_u64,
                        }),
                    },
                ))),
            }),
        );
        let mut cx = Context::from_waker(Waker::noop());
        let first = fut.as_mut().poll(&mut cx);
        assert!(matches!(first, Poll::Pending));
        let pending_spans = capture.spans();
        let _ = fut.await.expect("retry wait at ceiling succeeds");
        pending_spans
    });
    let telemetry = capture.finish();

    // Assert
    let mid_wait_span = mid_wait_spans
        .iter()
        .find(|span| span.name == OS_CLOCK_ADAPTER_SPAN_NAME)
        .expect("invoke span recorded before first Pending yield");
    assert_eq!(mid_wait_span.enter_count, mid_wait_span.exit_count);
    assert!(mid_wait_span.enter_count >= 1_u64);

    let span = telemetry
        .spans
        .iter()
        .find(|span| span.name == OS_CLOCK_ADAPTER_SPAN_NAME)
        .expect("invoke span recorded");
    assert_eq!(span.level, Level::INFO);
    assert_eq!(span.enter_count, span.exit_count);
    assert!(span.enter_count >= 2_u64);
    assert_eq!(
        span.field("run_key"),
        Some(
            "inner_family_call:0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a:1700000000123"
        )
    );
    assert_eq!(
        span.field("stage_id"),
        Some(
            "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
        )
    );
    assert_eq!(span.field("member_id"), Some("os_clock"));

    let retry_event = telemetry
        .events
        .iter()
        .find(|ev| ev.field("waited_millis").is_some())
        .expect("retry-wait INFO event recorded");
    assert_eq!(retry_event.level, Level::INFO);
    assert_eq!(retry_event.parent_span_id, Some(span.id));
    assert_eq!(
        retry_event.field("setting"),
        Some(OsClockSettingKey::CallDeadlineMillis.name())
    );
    assert_eq!(retry_event.field("attempt_index"), Some("7"));
    assert_eq!(retry_event.field("waited_millis"), Some("30000"));
    assert_eq!(retry_event.field("max_ceiling_millis"), Some("30000"));
    assert_eq!(retry_event.field("at_ceiling"), Some("true"));

    let outcome_event = telemetry
        .events
        .iter()
        .find(|ev| ev.field("duration_micros").is_some())
        .expect("outcome INFO event recorded");
    assert_eq!(outcome_event.level, Level::INFO);
    assert_eq!(outcome_event.parent_span_id, Some(span.id));
    assert!(
        outcome_event
            .field("duration_micros")
            .is_some_and(|raw| raw.parse::<u64>().is_ok())
    );
    assert_eq!(
        outcome_event.field("request_form_operation"),
        Some("retry_backoff_wait")
    );
    assert_eq!(
        outcome_event.field("output_form_operation"),
        Some("retry_backoff_wait")
    );
} // invoke_emits_span_zero_guard_across_await_and_retry_info_events

/// Covers: XA-10, BRANCH-OS-CLOCK-INVOKE-CALL-DEADLINE-EXCEEDED
/// Contract: an elapsed call deadline emits both a setting-named deadline WARN event and a structured outcome WARN event inside OS_CLOCK_ADAPTER_SPAN_NAME.
/// Arrange: four-form live OsClockAdapter with call_deadline_millis = 400 ms and a 1_050 ms RetryBackoffWait request.
/// Act: arm telemetry_capture::capture::arm, invoke RetryBackoffWait, and finish capture.
/// Assert: deadline WARN event names setting "call_deadline_millis", deadline_millis "400", operation "retry_backoff_wait", and disposition "pre_effect_failure"; outcome WARN event carries cause_kind "member_source", failure_kind "call_deadline_exceeded", and refusal_slot "none".
#[test]
fn invoke_emits_setting_named_deadline_and_outcome_warn_events() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(400_u64),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });
    let bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let form = ClockRequestForm::RetryBackoffWait(bounds);

    // Act
    let capture = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![ADAPTER_CAPTURE_TARGET.to_owned()]),
        max_records: Some(ADAPTER_CAPTURE_MAX_RECORDS),
    }));
    runtime.block_on(async {
        let adapter = build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides {
            settings: Some(settings),
            declaration: Some(declaration),
        });
        let _ = adapter
            .invoke(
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
                }),
            )
            .await
            .expect_err("over-deadline wait must fail");
    });
    let telemetry = capture.finish();

    // Assert
    let span = telemetry
        .spans
        .iter()
        .find(|span| span.name == OS_CLOCK_ADAPTER_SPAN_NAME)
        .expect("invoke span recorded");
    assert_eq!(span.enter_count, span.exit_count);
    assert!(span.enter_count >= 1_u64);

    let deadline_event = telemetry
        .events
        .iter()
        .find(|ev| ev.field("deadline_millis").is_some())
        .expect("deadline WARN event recorded");
    assert_eq!(deadline_event.level, Level::WARN);
    assert_eq!(deadline_event.parent_span_id, Some(span.id));
    assert_eq!(
        deadline_event.field("setting"),
        Some(OsClockSettingKey::CallDeadlineMillis.name())
    );
    assert_eq!(deadline_event.field("deadline_millis"), Some("400"));
    assert_eq!(
        deadline_event.field("operation"),
        Some("retry_backoff_wait")
    );
    assert_eq!(
        deadline_event.field("disposition"),
        Some("pre_effect_failure")
    );

    let outcome_event = telemetry
        .events
        .iter()
        .find(|ev| ev.field("duration_micros").is_some())
        .expect("outcome WARN event recorded");
    assert_eq!(outcome_event.level, Level::WARN);
    assert_eq!(outcome_event.parent_span_id, Some(span.id));
    assert!(
        outcome_event
            .field("duration_micros")
            .is_some_and(|raw| raw.parse::<u64>().is_ok())
    );
    assert_eq!(
        outcome_event.field("disposition"),
        Some("pre_effect_failure")
    );
    assert_eq!(outcome_event.field("cause_kind"), Some("member_source"));
    assert_eq!(
        outcome_event.field("failure_kind"),
        Some("call_deadline_exceeded")
    );
    assert_eq!(outcome_event.field("refusal_slot"), Some("none"));
} // invoke_emits_setting_named_deadline_and_outcome_warn_events

/// Covers: XA-06, BRANCH-OS-CLOCK-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-OS-CLOCK-INVOKE-WALL-CLOCK-BEFORE-UNIX-EPOCH
/// Contract: receipt refusals and pre-epoch SystemTimeError faults emit structured WARN outcome events carrying refusal_slot or confined system_time_underflow_millis inside OS_CLOCK_ADAPTER_SPAN_NAME.
/// Arrange: four-form adapter with WallClockSystemTimeError { underflow_millis: 42 } backend invoked once with ResumeByKey and once with Fresh WallClockSample.
/// Act: arm telemetry_capture::capture::arm, invoke both requests inside a paused Tokio runtime, and finish capture.
/// Assert: first outcome WARN event reports value_refusal/receipt_form_refusal/none/clock_request; second reports pre_effect_failure/member_source/wall_clock_before_unix_epoch/system_time_underflow/42/none.
#[test]
fn invoke_emits_refusal_slot_and_system_time_underflow_warn_events() {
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

    // Act
    let capture = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![ADAPTER_CAPTURE_TARGET.to_owned()]),
        max_records: Some(ADAPTER_CAPTURE_MAX_RECORDS),
    }));
    runtime.block_on(async {
        let adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration),
            }),
            InternalClockBackend::WallClockSystemTimeError {
                underflow_millis: 42_u64,
            },
        )
        .expect("matching settings and declaration construct adapter");
        let _ = adapter
            .invoke(
                build_clock_port_params(ClockPortParamsOverrides::default()),
                build_clock_port_payload(ClockPortPayloadOverrides {
                    idempotency_key: None,
                    envelope: Some(ClockInvocationEnvelope::ResumeByKey),
                }),
            )
            .await
            .expect_err("ResumeByKey must fail");
        let _ = adapter
            .invoke(
                build_clock_port_params(ClockPortParamsOverrides::default()),
                build_clock_port_payload(ClockPortPayloadOverrides::default()),
            )
            .await
            .expect_err("pre-epoch WallClockSample must fail");
    });
    let telemetry = capture.finish();

    // Assert
    assert_eq!(telemetry.spans.len(), 2_usize);
    assert_eq!(telemetry.events.len(), 2_usize);

    let refusal_event = &telemetry.events[0];
    assert_eq!(refusal_event.level, Level::WARN);
    assert_eq!(refusal_event.parent_span_id, Some(telemetry.spans[0].id));
    assert_eq!(refusal_event.field("disposition"), Some("value_refusal"));
    assert_eq!(
        refusal_event.field("cause_kind"),
        Some("receipt_form_refusal")
    );
    assert_eq!(refusal_event.field("failure_kind"), Some("none"));
    assert_eq!(refusal_event.field("refusal_slot"), Some("clock_request"));

    let underflow_event = &telemetry.events[1];
    assert_eq!(underflow_event.level, Level::WARN);
    assert_eq!(underflow_event.parent_span_id, Some(telemetry.spans[1].id));
    assert_eq!(
        underflow_event.field("disposition"),
        Some("pre_effect_failure")
    );
    assert_eq!(underflow_event.field("cause_kind"), Some("member_source"));
    assert_eq!(
        underflow_event.field("failure_kind"),
        Some("wall_clock_before_unix_epoch")
    );
    assert_eq!(
        underflow_event.field("syscall_diagnostic_kind"),
        Some("system_time_underflow")
    );
    assert_eq!(
        underflow_event.field("system_time_underflow_millis"),
        Some("42")
    );
    assert_eq!(underflow_event.field("refusal_slot"), Some("none"));
} // invoke_emits_refusal_slot_and_system_time_underflow_warn_events
