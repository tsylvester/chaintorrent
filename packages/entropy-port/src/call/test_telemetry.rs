//! Scoped thread-local `tracing` telemetry capture subscriber and process-global thread-routing dispatcher for [`super::call_entropy`] unit tests.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

const UNARMED_SPAN_ID: u64 = 1;

thread_local! {
    static ACTIVE_CALL_TELEMETRY: RefCell<Option<Arc<CallTelemetrySubscriber>>> =
        const { RefCell::new(None) };
}

static GLOBAL_TELEMETRY_ROUTER_INSTALLED: OnceLock<bool> = OnceLock::new();

#[derive(Clone, Debug, Default)]
pub(super) struct FieldVisitor {
    pub(super) str_fields: BTreeMap<String, String>,
    pub(super) u64_fields: BTreeMap<String, u64>,
    pub(super) debug_fields: Vec<String>,
}

impl Visit for FieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.str_fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64_fields.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.debug_fields
            .push(format!("{}={value:?}", field.name()));
    }
}

#[derive(Clone, Debug)]
pub(super) struct RecordedSpan {
    pub(super) name: String,
    pub(super) level: Level,
    pub(super) fields: FieldVisitor,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug)]
pub(super) struct RecordedEvent {
    pub(super) level: Level,
    pub(super) parent_span_id: Option<u64>,
    pub(super) fields: FieldVisitor,
}

#[derive(Default)]
pub(super) struct CallTelemetrySubscriber {
    next_id: AtomicU64,
    pub(super) spans: Mutex<BTreeMap<u64, RecordedSpan>>,
    pub(super) active_stack: Mutex<Vec<u64>>,
    pub(super) events: Mutex<Vec<RecordedEvent>>,
}

impl CallTelemetrySubscriber {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(BTreeMap::new()),
            active_stack: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }
}

impl Subscriber for CallTelemetrySubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let mut visitor = FieldVisitor::default();
        span.record(&mut visitor);
        self.spans.lock().expect("spans mutex not poisoned").insert(
            id,
            RecordedSpan {
                name: span.metadata().name().to_owned(),
                level: *span.metadata().level(),
                fields: visitor,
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
            .expect("spans mutex not poisoned")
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
                .expect("active_stack mutex not poisoned")
                .last()
                .copied()
        } else {
            None
        };
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        self.events
            .lock()
            .expect("events mutex not poisoned")
            .push(RecordedEvent {
                level: *event.metadata().level(),
                parent_span_id,
                fields: visitor,
            });
    }

    fn enter(&self, span: &Id) {
        let raw_id = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .expect("spans mutex not poisoned")
            .get_mut(&raw_id)
        {
            entry.enter_count = entry.enter_count.saturating_add(1);
        }
        self.active_stack
            .lock()
            .expect("active_stack mutex not poisoned")
            .push(raw_id);
    }

    fn exit(&self, span: &Id) {
        let raw_id = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .expect("spans mutex not poisoned")
            .get_mut(&raw_id)
        {
            entry.exit_count = entry.exit_count.saturating_add(1);
        }
        let popped = self
            .active_stack
            .lock()
            .expect("active_stack mutex not poisoned")
            .pop();
        assert_eq!(popped, Some(raw_id));
    }
}

struct ThreadRoutingTelemetrySubscriber;

fn current_thread_capture() -> Option<Arc<CallTelemetrySubscriber>> {
    ACTIVE_CALL_TELEMETRY.with(|cell| cell.borrow().as_ref().map(Arc::clone))
}

fn with_active_capture(op: impl FnOnce(&CallTelemetrySubscriber)) {
    if let Some(capture) = current_thread_capture() {
        op(&capture);
    }
}

impl Subscriber for ThreadRoutingTelemetrySubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        current_thread_capture().is_some_and(|capture| capture.enabled(metadata))
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        current_thread_capture().map_or_else(|| Id::from_u64(UNARMED_SPAN_ID), |c| c.new_span(span))
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        with_active_capture(|c| c.record(span, values));
    }

    fn record_follows_from(&self, span: &Id, follows: &Id) {
        with_active_capture(|c| c.record_follows_from(span, follows));
    }

    fn event(&self, event: &Event<'_>) {
        with_active_capture(|c| c.event(event));
    }

    fn enter(&self, span: &Id) {
        with_active_capture(|c| c.enter(span));
    }

    fn exit(&self, span: &Id) {
        with_active_capture(|c| c.exit(span));
    }
}

struct ActiveCallTelemetryGuard {
    previous: Option<Arc<CallTelemetrySubscriber>>,
}

impl Drop for ActiveCallTelemetryGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ACTIVE_CALL_TELEMETRY.with(|cell| {
            *cell.borrow_mut() = previous;
        });
    }
}

fn ensure_global_telemetry_router() -> bool {
    let installed = *GLOBAL_TELEMETRY_ROUTER_INSTALLED.get_or_init(|| {
        tracing::subscriber::set_global_default(ThreadRoutingTelemetrySubscriber).is_ok()
    });
    tracing::callsite::rebuild_interest_cache();
    installed
}

pub(super) fn with_call_telemetry<R>(
    subscriber: &Arc<CallTelemetrySubscriber>,
    action: impl FnOnce() -> R,
) -> R {
    if ensure_global_telemetry_router() {
        let previous =
            ACTIVE_CALL_TELEMETRY.with(|cell| cell.borrow_mut().replace(Arc::clone(subscriber)));
        let _guard = ActiveCallTelemetryGuard { previous };
        action()
    } else {
        tracing::subscriber::with_default(Arc::clone(subscriber), || {
            tracing::callsite::rebuild_interest_cache();
            action()
        })
    }
}
