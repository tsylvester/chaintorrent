//! Thread-routing `RecordingSubscriber` telemetry capture harness for [`super::call_delivery_proof`] unit tests.

#![allow(clippy::expect_used)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::OnceLock;

use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::error::DeliveryProofError;
use crate::port::DeliveryProofOperationOutput;

use super::DeliveryProofCallFuture;
use super::mock::block_on_future;
use super::telemetry::PROOF_PORT_CALL_SPAN_NAME;

const NON_RECORDING_SPAN_ID: u64 = u64::MAX;

static GLOBAL_RECORDING_SUBSCRIBER: OnceLock<()> = OnceLock::new();

thread_local! {
    static ACTIVE_THREAD_TELEMETRY: RefCell<Option<RecordedTelemetry>> = const { RefCell::new(None) };
}

#[derive(Clone, Debug, Default)]
pub(super) struct TelemetryFieldVisitor {
    pub(super) str_fields: BTreeMap<String, String>,
    pub(super) u64_fields: BTreeMap<String, u64>,
    pub(super) bool_fields: BTreeMap<String, bool>,
    pub(super) debug_fields: Vec<String>,
}

impl Visit for TelemetryFieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.str_fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64_fields.insert(field.name().to_owned(), value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.bool_fields.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.debug_fields
            .push(format!("{}={value:?}", field.name()));
    }
}

impl TelemetryFieldVisitor {
    pub(super) fn str_field(&self, key: &str) -> Option<&str> {
        self.str_fields.get(key).map(String::as_str)
    }

    pub(super) fn u64_field(&self, key: &str) -> Option<u64> {
        self.u64_fields.get(key).copied()
    }

    pub(super) fn bool_field(&self, key: &str) -> Option<bool> {
        self.bool_fields.get(key).copied()
    }

    pub(super) fn contains_substring(&self, forbidden: &str) -> bool {
        self.str_fields.values().any(|v| v.contains(forbidden))
            || self.debug_fields.iter().any(|v| v.contains(forbidden))
    }
}

#[derive(Clone, Debug)]
pub(super) struct RecordedSpan {
    pub(super) name: &'static str,
    pub(super) level: Level,
    pub(super) fields: TelemetryFieldVisitor,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug)]
pub(super) struct RecordedEvent {
    pub(super) level: Level,
    pub(super) parent_span_id: Option<u64>,
    pub(super) fields: TelemetryFieldVisitor,
}

#[derive(Clone, Debug)]
pub(super) struct RecordedTelemetry {
    next_span_id: u64,
    pub(super) spans: BTreeMap<u64, RecordedSpan>,
    pub(super) active_span_stack: Vec<u64>,
    pub(super) events: Vec<RecordedEvent>,
}

pub(super) struct CapturedCallTelemetry<T> {
    pub(super) outcome: T,
    pub(super) span: RecordedSpan,
    pub(super) event: RecordedEvent,
}

pub(super) struct SubscriberRunCapture<T> {
    pub(super) value: T,
    pub(super) snapshot: RecordedTelemetry,
}

pub(super) struct FinalizedCallTelemetry {
    pub(super) span: RecordedSpan,
    pub(super) event: RecordedEvent,
}

struct ThreadTelemetryCaptureGuard;

impl ThreadTelemetryCaptureGuard {
    fn activate() -> Self {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut guard = slot.borrow_mut();
            assert!(
                guard.is_none(),
                "nested telemetry capture on the same test thread is unsupported"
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
                .expect("ACTIVE_THREAD_TELEMETRY active on current test thread")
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
        let mut fields = TelemetryFieldVisitor::default();
        span.record(&mut fields);
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return Id::from_u64(NON_RECORDING_SPAN_ID);
            };
            let id = state.next_span_id;
            assert_ne!(id, NON_RECORDING_SPAN_ID);
            state.next_span_id = state.next_span_id.saturating_add(1_u64);
            state.spans.insert(
                id,
                RecordedSpan {
                    name: span.metadata().name(),
                    level: *span.metadata().level(),
                    fields,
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
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            if let Some(state) = borrow.as_mut()
                && let Some(recorded) = state.spans.get_mut(&id)
            {
                values.record(&mut recorded.fields);
            }
        });
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let is_capturing = ACTIVE_THREAD_TELEMETRY.with(|slot| slot.borrow().is_some());
        if !is_capturing {
            return;
        }
        let mut fields = TelemetryFieldVisitor::default();
        event.record(&mut fields);
        let explicit_parent = event.parent().map(Id::into_u64);
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            if let Some(state) = borrow.as_mut() {
                let parent_span_id =
                    explicit_parent.or_else(|| state.active_span_stack.last().copied());
                state.events.push(RecordedEvent {
                    level: *event.metadata().level(),
                    parent_span_id,
                    fields,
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

pub(super) fn with_recording_subscriber<T>(f: impl FnOnce() -> T) -> SubscriberRunCapture<T> {
    GLOBAL_RECORDING_SUBSCRIBER.get_or_init(|| {
        let _ = tracing::dispatcher::set_global_default(Dispatch::new(RecordingSubscriber));
    });
    let _guard = ThreadTelemetryCaptureGuard::activate();
    let value = f();
    let snapshot = RecordingSubscriber::current_snapshot();
    SubscriberRunCapture { value, snapshot }
}

pub(super) fn finalize_single_call(
    snapshot: RecordedTelemetry,
    expected_event_level: Level,
) -> FinalizedCallTelemetry {
    assert!(snapshot.active_span_stack.is_empty());
    assert_eq!(snapshot.spans.len(), 1_usize);
    let (&span_id, span) = snapshot
        .spans
        .iter()
        .next()
        .expect("single proof_port.call span recorded");
    assert_eq!(span.name, PROOF_PORT_CALL_SPAN_NAME);
    assert_eq!(span.name, "proof_port.call");
    assert_eq!(span.level, Level::INFO);
    assert!(span.enter_count >= 1_usize);
    assert_eq!(span.enter_count, span.exit_count);
    assert!(span.fields.debug_fields.is_empty());

    assert_eq!(snapshot.events.len(), 1_usize);
    let event = snapshot.events[0].clone();
    assert_eq!(event.level, expected_event_level);
    assert_eq!(event.parent_span_id, Some(span_id));
    assert!(event.fields.u64_field("duration_micros").is_some());
    assert!(event.fields.debug_fields.is_empty());
    FinalizedCallTelemetry {
        span: span.clone(),
        event,
    }
}

pub(super) fn capture_ok_call<'a>(
    make_future: impl FnOnce() -> DeliveryProofCallFuture<'a>,
) -> CapturedCallTelemetry<DeliveryProofOperationOutput> {
    let captured = with_recording_subscriber(|| {
        block_on_future(make_future()).expect("expected Ok(DeliveryProofOperationOutput)")
    });
    let finalized = finalize_single_call(captured.snapshot, Level::INFO);
    CapturedCallTelemetry {
        outcome: captured.value,
        span: finalized.span,
        event: finalized.event,
    }
}

pub(super) fn capture_err_call<'a>(
    make_future: impl FnOnce() -> DeliveryProofCallFuture<'a>,
) -> CapturedCallTelemetry<DeliveryProofError> {
    let captured = with_recording_subscriber(|| {
        block_on_future(make_future()).expect_err("expected Err(DeliveryProofError)")
    });
    let finalized = finalize_single_call(captured.snapshot, Level::WARN);
    CapturedCallTelemetry {
        outcome: captured.value,
        span: finalized.span,
        event: finalized.event,
    }
}
