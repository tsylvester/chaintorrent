//! Shared thread-scoped `tracing` `CallTelemetrySubscriber` and `TelemetryFieldVisitor` capture harness for [`super::call_envelope`] telemetry unit tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Dispatch, Event, Level, Metadata, Subscriber};

use crate::declaration::EnvelopeIdentifier;
use crate::error::EnvelopeError;

use super::mock_runner_common::poll_call_future_bounded;
use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::{
    EnvelopeCallDepsOverrides, EnvelopeCallFuture, EnvelopeCallOutput, EnvelopeCallParamsOverrides,
    EnvelopeCallPayloadOverrides, build_envelope_call_deps, build_envelope_call_params,
    build_envelope_call_payload, call_envelope,
};

pub(super) const EXPECTED_ENVELOPE_CALL_SPAN_NAME: &str = "envelope_port.call";

#[derive(Clone, Debug, Default)]
pub(super) struct TelemetryFieldVisitor {
    str_fields: BTreeMap<String, String>,
    u64_fields: BTreeMap<String, u64>,
    bool_fields: BTreeMap<String, bool>,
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

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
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

    pub(super) fn contains_substring(&self, forbidden: &str) -> bool {
        self.str_fields.values().any(|val| val.contains(forbidden))
            || self
                .debug_fields
                .iter()
                .any(|entry| entry.contains(forbidden))
    }
}

#[derive(Clone, Debug)]
pub(super) struct RecordedSpan {
    pub(super) name: String,
    level: Level,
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

pub(super) struct ExpectedSpanFields<'a> {
    pub(super) run_key: &'a str,
    pub(super) stage_id: &'a str,
    pub(super) member_id: &'a str,
}

pub(super) struct CapturedCallTelemetry<T> {
    pub(super) outcome: T,
    pub(super) span: RecordedSpan,
    pub(super) event: RecordedEvent,
}

struct FinalizedSingleCallTelemetry {
    span: RecordedSpan,
    event: RecordedEvent,
}

struct IdleInterestSubscriber;

impl Subscriber for IdleInterestSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, _event: &Event<'_>) {}

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct AnchorProbeCounts {
    span_count: usize,
    event_count: usize,
}

static TELEMETRY_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

fn ensure_telemetry_dispatch_anchor() {
    static TELEMETRY_ANCHOR: OnceLock<Dispatch> = OnceLock::new();
    let _ = TELEMETRY_ANCHOR.get_or_init(|| {
        let dispatch = Dispatch::new(IdleInterestSubscriber);
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        let ok_deps = TestConcreteEnvelopePort::build_deps_for(
            EnvelopeIdentifier::MlweCat5,
            TestPortFaultMode::Compliant,
        );
        let empty_deps = build_envelope_call_deps(EnvelopeCallDepsOverrides::default());
        for _ in 0_u8..64_u8 {
            let probe = CallTelemetrySubscriber::new_unanchored();
            let counts = tracing::subscriber::with_default(probe.clone(), || {
                tracing::callsite::rebuild_interest_cache();
                let _ = poll_call_future_bounded(call_envelope(
                    &ok_deps,
                    build_envelope_call_params(EnvelopeCallParamsOverrides::default()),
                    build_envelope_call_payload(EnvelopeCallPayloadOverrides::default()),
                ));
                let _ = poll_call_future_bounded(call_envelope(
                    &empty_deps,
                    build_envelope_call_params(EnvelopeCallParamsOverrides::default()),
                    build_envelope_call_payload(EnvelopeCallPayloadOverrides::default()),
                ));
                let span_count = probe
                    .spans
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len();
                let event_count = probe
                    .events
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len();
                AnchorProbeCounts {
                    span_count,
                    event_count,
                }
            });
            if counts.span_count == 2 && counts.event_count == 2 {
                break;
            }
            std::thread::yield_now();
        }
        tracing::callsite::rebuild_interest_cache();
        dispatch
    });
}

#[derive(Default)]
pub(super) struct CallTelemetrySubscriber {
    next_id: AtomicU64,
    pub(super) spans: Mutex<BTreeMap<u64, RecordedSpan>>,
    pub(super) active_stack: Mutex<Vec<u64>>,
    pub(super) events: Mutex<Vec<RecordedEvent>>,
}

impl CallTelemetrySubscriber {
    fn new_unanchored() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(BTreeMap::new()),
            active_stack: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn new() -> Arc<Self> {
        ensure_telemetry_dispatch_anchor();
        Self::new_unanchored()
    }

    pub(super) fn with_captured_default<R>(subscriber: &Arc<Self>, run: impl FnOnce() -> R) -> R {
        let _guard = TELEMETRY_CAPTURE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ensure_telemetry_dispatch_anchor();
        let output = tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            run()
        });
        tracing::callsite::rebuild_interest_cache();
        output
    }

    fn finalize_single_call(
        &self,
        expected_span: &ExpectedSpanFields<'_>,
    ) -> FinalizedSingleCallTelemetry {
        let active_empty = self
            .active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        assert!(
            active_empty,
            "active span stack must be empty when EnvelopeCallFuture finishes"
        );
        let spans = self.spans.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            spans.len(),
            1,
            "expected one envelope_port.call boundary span"
        );
        let (&span_id, span) = spans.iter().next().expect("recorded boundary span");
        assert_eq!(span.name, EXPECTED_ENVELOPE_CALL_SPAN_NAME);
        assert_eq!(span.level, Level::INFO);
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
        assert!(
            span.fields.debug_fields.is_empty(),
            "envelope_port.call span must record zero Debug fields: {:?}",
            span.fields.debug_fields
        );
        assert!(span.fields.u64_fields.is_empty());
        assert!(span.fields.bool_fields.is_empty());
        assert_eq!(span.fields.str_fields.len(), 3);
        assert_eq!(
            span.fields.str_field("run_key"),
            Some(expected_span.run_key)
        );
        assert_eq!(
            span.fields.str_field("stage_id"),
            Some(expected_span.stage_id)
        );
        assert_eq!(
            span.fields.str_field("member_id"),
            Some(expected_span.member_id)
        );

        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(events.len(), 1, "expected one structured outcome event");
        let event = events[0].clone();
        assert_eq!(event.parent_span_id, Some(span_id));
        assert!(event.fields.u64_field("duration_micros").is_some());
        assert!(
            event.fields.debug_fields.is_empty(),
            "outcome event must record zero Debug fields: {:?}",
            event.fields.debug_fields
        );
        FinalizedSingleCallTelemetry {
            span: span.clone(),
            event,
        }
    }

    pub(super) fn capture_ok_call<'a>(
        expected_span: &ExpectedSpanFields<'_>,
        make_future: impl FnOnce() -> EnvelopeCallFuture<'a>,
    ) -> CapturedCallTelemetry<EnvelopeCallOutput> {
        let subscriber = Self::new_unanchored();
        let outcome = Self::with_captured_default(&subscriber, || {
            poll_call_future_bounded(make_future())
                .expect("EnvelopeCallFuture resolves within bounded polls")
                .expect("expected Ok(EnvelopeCallOutput)")
        });
        let finalized = subscriber.finalize_single_call(expected_span);
        CapturedCallTelemetry {
            outcome,
            span: finalized.span,
            event: finalized.event,
        }
    }

    pub(super) fn capture_err_call<'a>(
        expected_span: &ExpectedSpanFields<'_>,
        make_future: impl FnOnce() -> EnvelopeCallFuture<'a>,
    ) -> CapturedCallTelemetry<EnvelopeError> {
        let subscriber = Self::new_unanchored();
        let outcome = Self::with_captured_default(&subscriber, || {
            poll_call_future_bounded(make_future())
                .expect("EnvelopeCallFuture resolves within bounded polls")
                .expect_err("expected Err(EnvelopeError)")
        });
        let finalized = subscriber.finalize_single_call(expected_span);
        CapturedCallTelemetry {
            outcome,
            span: finalized.span,
            event: finalized.event,
        }
    }
}

impl Subscriber for CallTelemetrySubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let mut fields = TelemetryFieldVisitor::default();
        span.record(&mut fields);
        self.spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                RecordedSpan {
                    name: span.metadata().name().to_owned(),
                    level: *span.metadata().level(),
                    fields,
                    enter_count: 0,
                    exit_count: 0,
                },
            );
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        if let Some(entry) = self
            .spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&span.into_u64())
        {
            values.record(&mut entry.fields);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let parent_span_id = if let Some(explicit) = event.parent() {
            Some(explicit.into_u64())
        } else if event.is_contextual() {
            self.active_stack
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last()
                .copied()
        } else {
            None
        };
        let mut fields = TelemetryFieldVisitor::default();
        event.record(&mut fields);
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(RecordedEvent {
                level: *event.metadata().level(),
                parent_span_id,
                fields,
            });
    }

    fn enter(&self, span: &Id) {
        let raw_id = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&raw_id)
        {
            entry.enter_count = entry.enter_count.saturating_add(1);
        }
        self.active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(raw_id);
    }

    fn exit(&self, span: &Id) {
        let raw_id = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&raw_id)
        {
            entry.exit_count = entry.exit_count.saturating_add(1);
        }
        let popped = self
            .active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        assert_eq!(popped, Some(raw_id));
    }
}
