//! Scoped `tracing::subscriber::with_default` unit tests proving `CLOCK_CALL_SPAN_NAME` fields, zero span-guard retention across `.await`, and structured `info!`/`warn!` outcome events.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockOperationKind,
    ClockRequestForm, ClockRequestProductOverrides, ClockRequestView,
    ClockStagePlanParamsOverrides, ClockTimestampForm, ClockTimestampProductOverrides,
    ClockTimestampView, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_clock_request_product, build_clock_stage_plan_params, build_clock_timestamp_product,
    build_retry_backoff_bounds, wrap_raw_clock_request_encoding_for_test,
};
use crate::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides, ClockProductSlot,
    ClockRefusalDetail, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use crate::port::ClockInvocationEnvelope;

use super::call_clock;
use super::interface::CLOCK_CALL_SPAN_NAME;
use super::mock::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_wired_clock_member,
};
use super::test::{ScriptedOutcomeClockPort, TestCohesiveClockPort, poll_future_ready};

#[derive(Clone, Debug)]
struct RecordedSpan {
    name: &'static str,
    str_fields: BTreeMap<String, String>,
    enter_count: usize,
    exit_count: usize,
}

#[derive(Clone, Debug)]
struct RecordedEvent {
    level: Level,
    parent_span_id: Option<u64>,
    str_fields: BTreeMap<String, String>,
    u64_fields: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Default)]
struct RecordedTelemetry {
    next_span_id: u64,
    spans: BTreeMap<u64, RecordedSpan>,
    active_span_stack: Vec<u64>,
    events: Vec<RecordedEvent>,
}

struct FieldVisitor<'a> {
    str_fields: &'a mut BTreeMap<String, String>,
    u64_fields: Option<&'a mut BTreeMap<String, u64>>,
}

impl Visit for FieldVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.str_fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if let Some(u64_map) = self.u64_fields.as_deref_mut() {
            u64_map.insert(field.name().to_owned(), value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.str_fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

struct RecordingSubscriber {
    state: Mutex<RecordedTelemetry>,
}

impl RecordingSubscriber {
    fn new() -> Self {
        Self {
            state: Mutex::new(RecordedTelemetry {
                next_span_id: 1_u64,
                spans: BTreeMap::new(),
                active_span_stack: Vec::new(),
                events: Vec::new(),
            }),
        }
    }

    fn current_snapshot() -> RecordedTelemetry {
        tracing::dispatcher::get_default(|dispatch| {
            dispatch
                .downcast_ref::<Self>()
                .expect("scoped RecordingSubscriber must be active default")
                .state
                .lock()
                .expect("RecordingSubscriber mutex must not poison")
                .clone()
        })
    }
}

impl Subscriber for RecordingSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut guard = self
            .state
            .lock()
            .expect("RecordingSubscriber mutex must not poison");
        let id = guard.next_span_id;
        guard.next_span_id = guard.next_span_id.saturating_add(1_u64);
        let mut str_fields = BTreeMap::new();
        span.record(&mut FieldVisitor {
            str_fields: &mut str_fields,
            u64_fields: None,
        });
        guard.spans.insert(
            id,
            RecordedSpan {
                name: span.metadata().name(),
                str_fields,
                enter_count: 0_usize,
                exit_count: 0_usize,
            },
        );
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let mut guard = self
            .state
            .lock()
            .expect("RecordingSubscriber mutex must not poison");
        if let Some(recorded) = guard.spans.get_mut(&span.into_u64()) {
            values.record(&mut FieldVisitor {
                str_fields: &mut recorded.str_fields,
                u64_fields: None,
            });
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut guard = self
            .state
            .lock()
            .expect("RecordingSubscriber mutex must not poison");
        let parent_span_id = event
            .parent()
            .map(Id::into_u64)
            .or_else(|| guard.active_span_stack.last().copied());
        let mut str_fields = BTreeMap::new();
        let mut u64_fields = BTreeMap::new();
        event.record(&mut FieldVisitor {
            str_fields: &mut str_fields,
            u64_fields: Some(&mut u64_fields),
        });
        guard.events.push(RecordedEvent {
            level: *event.metadata().level(),
            parent_span_id,
            str_fields,
            u64_fields,
        });
    }

    fn enter(&self, span: &Id) {
        let mut guard = self
            .state
            .lock()
            .expect("RecordingSubscriber mutex must not poison");
        let id = span.into_u64();
        if let Some(recorded) = guard.spans.get_mut(&id) {
            recorded.enter_count = recorded.enter_count.saturating_add(1_usize);
        }
        guard.active_span_stack.push(id);
    }

    fn exit(&self, span: &Id) {
        let mut guard = self
            .state
            .lock()
            .expect("RecordingSubscriber mutex must not poison");
        let id = span.into_u64();
        if let Some(recorded) = guard.spans.get_mut(&id) {
            recorded.exit_count = recorded.exit_count.saturating_add(1_usize);
        }
        let popped = guard.active_span_stack.pop();
        assert_eq!(popped, Some(id));
    }
}

/// Covers: XA-06, XA-10, BRANCH-CALL-CLOCK-SUCCESS
/// Contract: call_clock attaches CLOCK_CALL_SPAN_NAME via tracing::Instrument::instrument so zero span guard is retained across .await, encodes (run_key, stage_id, member_id) in lowercase hex and canonical .name() spellings, and emits a structured INFO outcome event carrying duration_micros and canonical form descriptors.
/// Arrange: cohesive OsClock member under tracing::subscriber::with_default(RecordingSubscriber::new(), ...), SagaCompensation StageIdempotencyKey ([0xAB; 32], [0xCD; 64], 1_700_000_055_000), and multi-poll XA-10 RetryBackoffWait(250, 10_000, 6) request at attempt 1 with 25 ms jitter (wait 525 ms).
/// Act: create the CallClockFuture (verifying zero span entry before polling), poll once to Poll::Pending (capturing mid-suspension telemetry), and poll a second time to Poll::Ready(Ok(_)).
/// Assert: pre-poll enter_count is 0; mid-suspension poll 1 returns Pending with active_span_stack empty, enter_count == 1, exit_count == 1, and zero events; completion poll 2 returns Ok(RetryWindowCompleted) with active_span_stack empty, enter_count == 2, exit_count == 2, span name "clock_port.call", exact lowercase-hex and canonical (run_key, stage_id, member_id), and one INFO event parented to the span carrying u64 duration_micros and canonical requested_form and output_form descriptors.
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
        accepted_request_forms: Some(std::collections::BTreeSet::from([retry_form])),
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

    // Act
    let (pre_poll_snap, pending_is_pending, pending_snap, second_poll, final_snap) =
        tracing::subscriber::with_default(RecordingSubscriber::new(), || {
            let mut future = call_clock(&deps, params, payload);
            let before = RecordingSubscriber::current_snapshot();
            let mut context = Context::from_waker(Waker::noop());
            let first = future.as_mut().poll(&mut context);
            let mid = RecordingSubscriber::current_snapshot();
            let second = future.as_mut().poll(&mut context);
            let after = RecordingSubscriber::current_snapshot();
            (before, matches!(first, Poll::Pending), mid, second, after)
        });

    // Assert
    let pre_span = pre_poll_snap
        .spans
        .get(&1_u64)
        .expect("call_clock span registered");
    assert_eq!(pre_span.enter_count, 0_usize);
    assert!(pre_poll_snap.active_span_stack.is_empty());

    assert!(pending_is_pending);
    let mid_span = pending_snap
        .spans
        .get(&1_u64)
        .expect("call_clock span present at Pending suspension");
    assert!(pending_snap.active_span_stack.is_empty());
    assert_eq!(mid_span.enter_count, 1_usize);
    assert_eq!(mid_span.exit_count, 1_usize);
    assert!(pending_snap.events.is_empty());

    let emitted_product = match second_poll {
        Poll::Ready(Ok(product)) => product,
        Poll::Ready(Err(err)) => panic!("expected retry success, got {err}"),
        Poll::Pending => panic!("expected Ready on second poll"),
    };
    assert_eq!(
        emitted_product.form(),
        ClockTimestampForm::RetryWindowCompleted(retry_bounds)
    );
    assert!(final_snap.active_span_stack.is_empty());
    let final_span = final_snap
        .spans
        .get(&1_u64)
        .expect("call_clock span recorded");
    assert_eq!(final_span.enter_count, 2_usize);
    assert_eq!(final_span.exit_count, 2_usize);
    assert_eq!(final_span.name, CLOCK_CALL_SPAN_NAME);
    assert_eq!(final_span.name, "clock_port.call");
    assert_eq!(
        final_span.str_fields.get("run_key").map(String::as_str),
        Some(&*format!(
            "saga_compensation:{}:1700000055000",
            "ab".repeat(CORRELATION_ID_BYTE_LENGTH)
        ))
    );
    assert_eq!(
        final_span.str_fields.get("stage_id").map(String::as_str),
        Some(&*"cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH))
    );
    assert_eq!(
        final_span.str_fields.get("member_id").map(String::as_str),
        Some("os_clock")
    );

    assert_eq!(final_snap.events.len(), 1_usize);
    let event = &final_snap.events[0];
    assert_eq!(event.level, Level::INFO);
    assert_eq!(event.parent_span_id, Some(1_u64));
    assert!(event.u64_fields.contains_key("duration_micros"));
    assert_eq!(
        event.str_fields.get("requested_form").map(String::as_str),
        Some("retry_backoff_wait(base_delay_millis=250,max_ceiling_millis=10000,max_attempts=6)")
    );
    assert_eq!(
        event.str_fields.get("output_form").map(String::as_str),
        Some(
            "retry_window_completed(base_delay_millis=250,max_ceiling_millis=10000,max_attempts=6)"
        )
    );
} // call_clock_emits_info_outcome_inside_non_guard_retaining_clock_call_span

/// Covers: XA-06, XA-10, BRANCH-CALL-CLOCK-UNSELECTED-IDENTIFIER, BRANCH-CALL-CLOCK-RESUME-BY-KEY-REFUSED, BRANCH-CALL-CLOCK-INPUT-FORM-REFUSED, BRANCH-CALL-CLOCK-PORT-ERROR-PROPAGATED, BRANCH-CALL-CLOCK-OUTPUT-FORM-REFUSED
/// Contract: call_clock emits a secret-free structured WARN event inside CLOCK_CALL_SPAN_NAME across every refusal and port-error branch carrying u64 duration_micros, canonical form descriptors, ClockDisposition::name, ClockRefusalKind::name (or "member_source"), and ClockProductSlot::name.
/// Arrange: six failure scenarios executed under tracing::subscriber::with_default(RecordingSubscriber::new(), ...) covering unwired OsClock, ResumeByKey, input-form refusal, propagated MemberSource PreEffectFailure, propagated RefusalDetail LiveLeaseConflict, and divergent output-form refusal on TimestampOutput.
/// Act: execute call_clock inside tracing::subscriber::with_default for each scenario and capture both the returned Err(ClockError) and RecordedTelemetry snapshot.
/// Assert: every scenario returns its exact whole-error ClockError and emits exactly one WARN event parented to "clock_port.call" carrying u64 duration_micros, canonical requested_form and output_form descriptors, and exact canonical disposition, refusal_kind, and product_slot spellings without Debug or member Display text.
#[test]
fn call_clock_emits_warn_outcomes_inside_span_for_every_refusal_and_error_branch() {
    // Arrange
    let default_declaration = build_clock_declaration(ClockDeclarationOverrides::default());
    let wired_cohesive_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(TestCohesiveClockPort::new(
                    default_declaration.clone(),
                    1_700_000_020_000_u64,
                    50_000_u64,
                    5_000_u64,
                    None,
                )),
                WiredClockMemberOverrides {
                    declaration: Some(default_declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let empty_deps = build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());
    let scripted_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(ScriptedOutcomeClockPort::queue([
                    Err(build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::PreEffectFailure),
                        cause: Some(ClockErrorCause::from_member_error(
                            build_synthetic_clock_member_error(
                                SyntheticClockMemberErrorOverrides {
                                    operation: Some(ClockOperationKind::WallClockSample),
                                    diagnostic_code: Some(909_u32),
                                },
                            ),
                        )),
                    })),
                    Err(build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                        cause: Some(ClockErrorCause::RefusalDetail(
                            ClockRefusalDetail::LiveLeaseConflict,
                        )),
                    })),
                    Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(ClockTimestampForm::Monotonic),
                            view: Some(ClockTimestampView::Monotonic {
                                monotonic_millis: 33_000_u64,
                            }),
                        },
                    )),
                ])),
                WiredClockMemberOverrides::default(),
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let default_params = build_call_clock_params(CallClockParamsOverrides::default());

    let scenarios = [
        (
            "BRANCH-CALL-CLOCK-UNSELECTED-IDENTIFIER",
            &empty_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides::default()),
            ClockDisposition::ValueRefusal,
            Some(ClockRefusalDetail::UnselectedIdentifier {
                identifier: ClockIdentifier::OsClock,
            }),
            "wall_clock_sample",
            "wall_clock",
            "value_refusal",
            "unselected_identifier",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-RESUME-BY-KEY-REFUSED",
            &wired_cohesive_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::ResumeByKey),
            }),
            ClockDisposition::ValueRefusal,
            Some(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
            "wall_clock_sample",
            "wall_clock",
            "value_refusal",
            "receipt_form_refusal",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-INPUT-FORM-REFUSED",
            &wired_cohesive_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(
                        ClockRequestForm::MonotonicSample,
                        b"BAD".to_vec(),
                    ),
                )),
            }),
            ClockDisposition::ValueRefusal,
            Some(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
            "wall_clock_sample",
            "wall_clock",
            "value_refusal",
            "receipt_form_refusal",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-PORT-ERROR-PROPAGATED (MemberSource)",
            &scripted_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides::default()),
            ClockDisposition::PreEffectFailure,
            None,
            "wall_clock_sample",
            "wall_clock",
            "pre_effect_failure",
            "member_source",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-PORT-ERROR-PROPAGATED (RefusalDetail)",
            &scripted_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides::default()),
            ClockDisposition::AmbiguousInFlightFailure,
            Some(ClockRefusalDetail::LiveLeaseConflict),
            "wall_clock_sample",
            "wall_clock",
            "ambiguous_in_flight_failure",
            "live_lease_conflict",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-OUTPUT-FORM-REFUSED",
            &scripted_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides::default()),
            ClockDisposition::ValueRefusal,
            Some(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::TimestampOutput,
            }),
            "wall_clock_sample",
            "monotonic",
            "value_refusal",
            "receipt_form_refusal",
            "clock_timestamp",
        ),
    ];

    for (
        case_name,
        deps_ref,
        params,
        payload,
        expected_disp,
        expected_refusal_opt,
        expected_requested_form,
        expected_output_form,
        expected_disposition,
        expected_refusal_kind,
        expected_product_slot,
    ) in scenarios
    {
        let expected_cause = match expected_refusal_opt {
            Some(detail) => ClockErrorCause::RefusalDetail(detail),
            None => ClockErrorCause::from_member_error(build_synthetic_clock_member_error(
                SyntheticClockMemberErrorOverrides::default(),
            )),
        };
        let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(expected_disp),
            cause: Some(expected_cause),
        });
        // Act
        let (outcome, snap) = tracing::subscriber::with_default(RecordingSubscriber::new(), || {
            let res = poll_future_ready(call_clock(deps_ref, params, payload));
            (res, RecordingSubscriber::current_snapshot())
        });

        // Assert
        let actual_error = outcome.expect_err("failure branch must return Err");
        assert_eq!(actual_error, expected_error, "{case_name}");
        let span = snap.spans.get(&1_u64).expect("call_clock span recorded");
        assert_eq!(span.name, CLOCK_CALL_SPAN_NAME, "{case_name}");
        assert_eq!(snap.events.len(), 1_usize, "{case_name}");
        let event = &snap.events[0];
        assert_eq!(event.level, Level::WARN, "{case_name}");
        assert_eq!(event.parent_span_id, Some(1_u64), "{case_name}");
        assert!(
            event.u64_fields.contains_key("duration_micros"),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("requested_form").map(String::as_str),
            Some(expected_requested_form),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("output_form").map(String::as_str),
            Some(expected_output_form),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("disposition").map(String::as_str),
            Some(expected_disposition),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("refusal_kind").map(String::as_str),
            Some(expected_refusal_kind),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("product_slot").map(String::as_str),
            Some(expected_product_slot),
            "{case_name}"
        );
        for value in event.str_fields.values() {
            assert!(!value.contains("909"), "{case_name}");
            assert!(!value.contains("OsClock"), "{case_name}");
        }
    }
} // call_clock_emits_warn_outcomes_inside_span_for_every_refusal_and_error_branch
