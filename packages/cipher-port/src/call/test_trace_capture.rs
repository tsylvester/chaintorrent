//! Process-global `Interest::always()` thread-routing `tracing` span/event recorder for [`super`] unit tests (`CR-01`).

#![allow(clippy::expect_used)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTraceRecord {
    pub(super) span_fields: Vec<BTreeMap<String, String>>,
    pub(super) event_fields: Vec<BTreeMap<String, String>>,
}

struct MapFieldVisitor {
    fields: BTreeMap<String, String>,
}

impl MapFieldVisitor {
    fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
        }
    }
}

impl Visit for MapFieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.fields
            .insert(field.name().to_string(), format!("{value:?}"));
    }
}

thread_local! {
    static ACTIVE_TRACE_CAPTURE: RefCell<Option<Arc<Mutex<CapturedTraceRecord>>>> =
        const { RefCell::new(None) };
}

static GLOBAL_TRACE_SUBSCRIBER_INIT: Once = Once::new();
static GLOBAL_TRACE_SUBSCRIBER_INSTALLED: AtomicBool = AtomicBool::new(false);

struct ThreadRoutingCaptureSubscriber {
    next_id: AtomicU64,
}

impl ThreadRoutingCaptureSubscriber {
    const fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
        }
    }

    fn active_capture() -> Option<Arc<Mutex<CapturedTraceRecord>>> {
        ACTIVE_TRACE_CAPTURE.with(|slot| slot.borrow().clone())
    }
}

impl Subscriber for ThreadRoutingCaptureSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        if let Some(captured) = Self::active_capture() {
            let mut visitor = MapFieldVisitor::new();
            span.record(&mut visitor);
            captured
                .lock()
                .expect("trace capture mutex poisoned")
                .span_fields
                .push(visitor.fields);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        Id::from_u64(id)
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        if let Some(captured) = Self::active_capture() {
            let mut visitor = MapFieldVisitor::new();
            values.record(&mut visitor);
            captured
                .lock()
                .expect("trace capture mutex poisoned")
                .span_fields
                .push(visitor.fields);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if let Some(captured) = Self::active_capture() {
            let mut visitor = MapFieldVisitor::new();
            event.record(&mut visitor);
            captured
                .lock()
                .expect("trace capture mutex poisoned")
                .event_fields
                .push(visitor.fields);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct ActiveTraceCaptureGuard {
    previous: Option<Arc<Mutex<CapturedTraceRecord>>>,
}

impl Drop for ActiveTraceCaptureGuard {
    fn drop(&mut self) {
        ACTIVE_TRACE_CAPTURE.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

pub(super) fn capture_tracing<T>(action: impl FnOnce() -> T) -> (T, CapturedTraceRecord) {
    GLOBAL_TRACE_SUBSCRIBER_INIT.call_once(|| {
        let installed =
            tracing::subscriber::set_global_default(ThreadRoutingCaptureSubscriber::new()).is_ok();
        GLOBAL_TRACE_SUBSCRIBER_INSTALLED.store(installed, Ordering::SeqCst);
    });
    let _fallback_guard = (!GLOBAL_TRACE_SUBSCRIBER_INSTALLED.load(Ordering::SeqCst))
        .then(|| tracing::subscriber::set_default(ThreadRoutingCaptureSubscriber::new()));
    tracing::callsite::rebuild_interest_cache();

    let captured = Arc::new(Mutex::new(CapturedTraceRecord::default()));
    let previous = ACTIVE_TRACE_CAPTURE.with(|slot| slot.borrow_mut().replace(captured.clone()));
    let _capture_guard = ActiveTraceCaptureGuard { previous };

    let outcome = action();
    let record = captured
        .lock()
        .expect("trace capture mutex poisoned")
        .clone();
    (outcome, record)
}
