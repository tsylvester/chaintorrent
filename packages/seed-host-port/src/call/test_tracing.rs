//! Process-global `Interest::always()` thread-routing `tracing` capture helper for [`super`] unit tests.

#![allow(clippy::expect_used)]

use std::cell::RefCell;
use std::sync::{Arc, Mutex, Once};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

static INSTALL_THREAD_ROUTING_SUBSCRIBER: Once = Once::new();

thread_local! {
    static ACTIVE_CAPTURE: RefCell<Option<CapturingTracingSubscriber>> =
        const { RefCell::new(None) };
}

#[derive(Clone, Debug)]
pub(super) struct CapturedField {
    pub(super) _name: String,
    pub(super) _value: String,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedSpanRecord {
    pub(super) _span_name: String,
    pub(super) _fields: Vec<CapturedField>,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedEventRecord {
    pub(super) _fields: Vec<CapturedField>,
}

#[derive(Default)]
struct FieldTranscriptVisitor {
    rendered_fields: Vec<CapturedField>,
}

impl Visit for FieldTranscriptVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.rendered_fields.push(CapturedField {
            _name: field.name().to_owned(),
            _value: format!("{value:?}"),
        });
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.rendered_fields.push(CapturedField {
            _name: field.name().to_owned(),
            _value: value.to_owned(),
        });
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.rendered_fields.push(CapturedField {
            _name: field.name().to_owned(),
            _value: value.to_string(),
        });
    }
}

#[derive(Clone, Default)]
pub(super) struct CapturingTracingSubscriber {
    pub(super) spans: Arc<Mutex<Vec<CapturedSpanRecord>>>,
    pub(super) events: Arc<Mutex<Vec<CapturedEventRecord>>>,
}

impl Subscriber for CapturingTracingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut visitor = FieldTranscriptVisitor::default();
        span.record(&mut visitor);
        let mut guard = self.spans.lock().expect("span capture lock unpoisoned");
        guard.push(CapturedSpanRecord {
            _span_name: span.metadata().name().to_owned(),
            _fields: visitor.rendered_fields,
        });
        let next_id = u64::try_from(guard.len()).unwrap_or(1_u64);
        Id::from_u64(next_id)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldTranscriptVisitor::default();
        event.record(&mut visitor);
        let mut guard = self.events.lock().expect("event capture lock unpoisoned");
        guard.push(CapturedEventRecord {
            _fields: visitor.rendered_fields,
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct ThreadRoutingTracingSubscriber;

impl Subscriber for ThreadRoutingTracingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        ACTIVE_CAPTURE
            .try_with(|slot| slot.borrow().is_some())
            .unwrap_or(false)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        ACTIVE_CAPTURE
            .try_with(|slot| {
                slot.borrow()
                    .as_ref()
                    .map_or_else(|| Id::from_u64(1_u64), |active| active.new_span(span))
            })
            .unwrap_or_else(|_| Id::from_u64(1_u64))
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let _ = ACTIVE_CAPTURE.try_with(|slot| {
            if let Some(active) = slot.borrow().as_ref() {
                active.record(span, values);
            }
        });
    }

    fn record_follows_from(&self, span: &Id, follows: &Id) {
        let _ = ACTIVE_CAPTURE.try_with(|slot| {
            if let Some(active) = slot.borrow().as_ref() {
                active.record_follows_from(span, follows);
            }
        });
    }

    fn event(&self, event: &Event<'_>) {
        let _ = ACTIVE_CAPTURE.try_with(|slot| {
            if let Some(active) = slot.borrow().as_ref() {
                active.event(event);
            }
        });
    }

    fn enter(&self, span: &Id) {
        let _ = ACTIVE_CAPTURE.try_with(|slot| {
            if let Some(active) = slot.borrow().as_ref() {
                active.enter(span);
            }
        });
    }

    fn exit(&self, span: &Id) {
        let _ = ACTIVE_CAPTURE.try_with(|slot| {
            if let Some(active) = slot.borrow().as_ref() {
                active.exit(span);
            }
        });
    }
}

struct ActiveCaptureGuard {
    previous: Option<CapturingTracingSubscriber>,
}

impl Drop for ActiveCaptureGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        let _ = ACTIVE_CAPTURE.try_with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}

pub(super) fn with_captured_tracing<T>(
    subscriber: CapturingTracingSubscriber,
    run: impl FnOnce() -> T,
) -> T {
    INSTALL_THREAD_ROUTING_SUBSCRIBER.call_once(|| {
        let _ = tracing::subscriber::set_global_default(ThreadRoutingTracingSubscriber);
        tracing::callsite::rebuild_interest_cache();
    });
    tracing::callsite::rebuild_interest_cache();
    let previous = ACTIVE_CAPTURE.with(|slot| slot.borrow_mut().replace(subscriber));
    let _guard = ActiveCaptureGuard { previous };
    run()
}
