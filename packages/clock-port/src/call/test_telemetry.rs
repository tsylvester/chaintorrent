//! Process-global thread-routing `RecordingSubscriber` harness (`tracing::dispatcher::set_global_default`) and unit tests proving `CLOCK_CALL_SPAN_NAME` fields, zero span-guard retention across `.await`, and structured `INFO` outcome events.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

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
use super::test::{TestCohesiveClockPort, poll_future_ready};

const NON_RECORDING_SPAN_ID: u64 = u64::MAX;
const MAX_CALLSITE_WARMUP_ATTEMPTS: u16 = 256_u16;

static GLOBAL_RECORDING_SUBSCRIBER: OnceLock<bool> = OnceLock::new();

thread_local! {
    static ACTIVE_THREAD_TELEMETRY: RefCell<Option<RecordedTelemetry>> = const { RefCell::new(None) };
}

#[derive(Clone, Debug)]
pub(super) struct RecordedSpan {
    pub(super) name: &'static str,
    pub(super) str_fields: BTreeMap<String, String>,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug)]
pub(super) struct RecordedEvent {
    pub(super) level: Level,
    pub(super) parent_span_id: Option<u64>,
    pub(super) str_fields: BTreeMap<String, String>,
    pub(super) u64_fields: BTreeMap<String, u64>,
}

#[derive(Clone, Debug)]
pub(super) struct RecordedTelemetry {
    next_span_id: u64,
    pub(super) spans: BTreeMap<u64, RecordedSpan>,
    pub(super) active_span_stack: Vec<u64>,
    pub(super) events: Vec<RecordedEvent>,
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

struct ThreadTelemetryCaptureGuard;

impl ThreadTelemetryCaptureGuard {
    fn activate() -> Self {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut guard = slot.borrow_mut();
            assert!(
                guard.is_none(),
                "nested with_recording_subscriber capture on the same thread is unsupported"
            );
            *guard = Some(RecordedTelemetry {
                next_span_id: 1_u64,
                spans: BTreeMap::new(),
                active_span_stack: Vec::new(),
                events: Vec::new(),
            });
        });
        Self
    }
}

impl Drop for ThreadTelemetryCaptureGuard {
    fn drop(&mut self) {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

pub(super) struct RecordingSubscriber;

impl RecordingSubscriber {
    pub(super) fn current_snapshot() -> RecordedTelemetry {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            slot.borrow()
                .clone()
                .expect("ACTIVE_THREAD_TELEMETRY must be active on the current test thread")
        })
    }
}

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let is_capturing = ACTIVE_THREAD_TELEMETRY.with(|slot| slot.borrow().is_some());
        if !is_capturing {
            return Id::from_u64(NON_RECORDING_SPAN_ID);
        }
        let mut str_fields = BTreeMap::new();
        span.record(&mut FieldVisitor {
            str_fields: &mut str_fields,
            u64_fields: None,
        });
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return Id::from_u64(NON_RECORDING_SPAN_ID);
            };
            let id = state.next_span_id;
            assert_ne!(
                id, NON_RECORDING_SPAN_ID,
                "captured span counter reached reserved NON_RECORDING_SPAN_ID"
            );
            state.next_span_id = state.next_span_id.saturating_add(1_u64);
            state.spans.insert(
                id,
                RecordedSpan {
                    name: span.metadata().name(),
                    str_fields,
                    enter_count: 0_usize,
                    exit_count: 0_usize,
                },
            );
            Id::from_u64(id)
        })
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let id = span.into_u64();
        if id == NON_RECORDING_SPAN_ID {
            return;
        }
        let is_capturing = ACTIVE_THREAD_TELEMETRY.with(|slot| slot.borrow().is_some());
        if !is_capturing {
            return;
        }
        let mut recorded_str_fields = BTreeMap::new();
        values.record(&mut FieldVisitor {
            str_fields: &mut recorded_str_fields,
            u64_fields: None,
        });
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            if let Some(state) = borrow.as_mut()
                && let Some(recorded) = state.spans.get_mut(&id)
            {
                recorded.str_fields.extend(recorded_str_fields);
            }
        });
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let is_capturing = ACTIVE_THREAD_TELEMETRY.with(|slot| slot.borrow().is_some());
        if !is_capturing {
            return;
        }
        let mut str_fields = BTreeMap::new();
        let mut u64_fields = BTreeMap::new();
        event.record(&mut FieldVisitor {
            str_fields: &mut str_fields,
            u64_fields: Some(&mut u64_fields),
        });
        let explicit_parent = event.parent().map(Id::into_u64);
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            if let Some(state) = borrow.as_mut() {
                let parent_span_id =
                    explicit_parent.or_else(|| state.active_span_stack.last().copied());
                state.events.push(RecordedEvent {
                    level: *event.metadata().level(),
                    parent_span_id,
                    str_fields,
                    u64_fields,
                });
            }
        });
    }

    fn enter(&self, span: &Id) {
        let id = span.into_u64();
        if id == NON_RECORDING_SPAN_ID {
            return;
        }
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            if let Some(state) = borrow.as_mut()
                && let Some(recorded) = state.spans.get_mut(&id)
            {
                recorded.enter_count = recorded.enter_count.saturating_add(1_usize);
                state.active_span_stack.push(id);
            }
        });
    }

    fn exit(&self, span: &Id) {
        let id = span.into_u64();
        if id == NON_RECORDING_SPAN_ID {
            return;
        }
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            if let Some(state) = borrow.as_mut()
                && let Some(recorded) = state.spans.get_mut(&id)
            {
                recorded.exit_count = recorded.exit_count.saturating_add(1_usize);
                let popped = state.active_span_stack.pop();
                assert_eq!(popped, Some(id));
            }
        });
    }
}

fn install_global_recording_subscriber() -> bool {
    *GLOBAL_RECORDING_SUBSCRIBER.get_or_init(|| {
        let global_installed =
            tracing::dispatcher::set_global_default(Dispatch::new(RecordingSubscriber)).is_ok();
        let declaration = build_clock_declaration(ClockDeclarationOverrides::default());
        let ok_deps = build_call_clock_deps(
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
        let empty_deps = build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());
        let mut warmed_up = false;
        for _ in 0_u16..MAX_CALLSITE_WARMUP_ATTEMPTS {
            let _local_guard =
                (!global_installed).then(|| tracing::subscriber::set_default(RecordingSubscriber));
            let capture_guard = ThreadTelemetryCaptureGuard::activate();
            tracing::callsite::rebuild_interest_cache();
            let _ = poll_future_ready(call_clock(
                &ok_deps,
                build_call_clock_params(CallClockParamsOverrides::default()),
                build_call_clock_payload(CallClockPayloadOverrides::default()),
            ));
            let _ = poll_future_ready(call_clock(
                &empty_deps,
                build_call_clock_params(CallClockParamsOverrides::default()),
                build_call_clock_payload(CallClockPayloadOverrides::default()),
            ));
            let captured = RecordingSubscriber::current_snapshot();
            drop(capture_guard);
            let saw_info = captured
                .events
                .iter()
                .any(|event| event.level == Level::INFO);
            let saw_warn = captured
                .events
                .iter()
                .any(|event| event.level == Level::WARN);
            if captured.spans.len() == 2_usize
                && captured.events.len() == 2_usize
                && saw_info
                && saw_warn
            {
                warmed_up = true;
                break;
            }
            std::thread::yield_now();
        }
        tracing::callsite::rebuild_interest_cache();
        assert!(
            warmed_up,
            "clock_port.call tracing callsites must finish registration warmup"
        );
        global_installed
    })
}

pub(super) fn with_recording_subscriber<T>(f: impl FnOnce() -> T) -> T {
    let global_installed = install_global_recording_subscriber();
    let _local_guard = (!global_installed).then(|| {
        let guard = tracing::subscriber::set_default(RecordingSubscriber);
        tracing::callsite::rebuild_interest_cache();
        guard
    });
    let _capture_guard = ThreadTelemetryCaptureGuard::activate();
    f()
}

/// Covers: XA-06, XA-10, BRANCH-CALL-CLOCK-SUCCESS
/// Contract: call_clock attaches CLOCK_CALL_SPAN_NAME via tracing::Instrument::instrument so zero span guard is retained across .await, encodes (run_key, stage_id, member_id) in lowercase hex and canonical .name() spellings, and emits a structured INFO outcome event carrying duration_micros and canonical form descriptors.
/// Arrange: cohesive OsClock member under process-global thread-routing RecordingSubscriber capture, SagaCompensation StageIdempotencyKey ([0xAB; 32], [0xCD; 64], 1_700_000_055_000), and multi-poll XA-10 RetryBackoffWait(250, 10_000, 6) request at attempt 1 with 25 ms jitter (wait 525 ms).
/// Act: inside with_recording_subscriber, create the CallClockFuture (verifying zero span entry before polling), poll once to Poll::Pending (capturing mid-suspension telemetry), and poll a second time to Poll::Ready(Ok(_)).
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
        with_recording_subscriber(|| {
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
