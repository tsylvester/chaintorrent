//! Process-global thread-routing `tracing` telemetry capture subscriber and fallback guard for [`super`] unit tests.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once};
use std::thread::{self, ThreadId};

use tracing::field::{Field, Visit};
use tracing::metadata::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::{DefaultGuard, Interest};
use tracing::{Event, Metadata, Subscriber};

use super::interface::{SharedTestTelemetry, TestTelemetryEventMap};

#[derive(Clone, Debug, Default)]
pub(super) struct RecordedTelemetry {
    pub(super) span_names: Vec<String>,
    pub(super) span_fields: TestTelemetryEventMap,
    pub(super) events: Vec<TestTelemetryEventMap>,
}

impl RecordedTelemetry {
    pub(super) fn has_setting_event(&self, setting: &str) -> bool {
        self.events
            .iter()
            .any(|event| event.get("setting").map(String::as_str) == Some(setting))
    }

    pub(super) fn has_span(&self, name: &str) -> bool {
        self.span_names.iter().any(|span| span == name)
    }

    pub(super) fn rendered_all(&self) -> String {
        format!(
            "spans={:?} span_fields={:?} events={:?}",
            self.span_names, self.span_fields, self.events
        )
    }
}

struct MapVisitor<'a> {
    target: &'a mut TestTelemetryEventMap,
}

impl Visit for MapVisitor<'_> {
    fn record_u64(&mut self, field: &Field, value: u64) {
        let _ = self
            .target
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        let _ = self
            .target
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let _ = self
            .target
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = self
            .target
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

static GLOBAL_TELEMETRY_INIT: Once = Once::new();
static GLOBAL_ROUTING_ACTIVE: AtomicBool = AtomicBool::new(false);

thread_local! {
    static THREAD_TELEMETRY_CAPTURE: RefCell<Option<SharedTestTelemetry>> =
        const { RefCell::new(None) };
}

fn lock_unpoisoned(state: &Mutex<RecordedTelemetry>) -> MutexGuard<'_, RecordedTelemetry> {
    match state.lock() {
        Ok(locked) => locked,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn record_span_into(recorded: &mut RecordedTelemetry, span: &Attributes<'_>) {
    recorded.span_names.push(span.metadata().name().to_owned());
    let mut visitor = MapVisitor {
        target: &mut recorded.span_fields,
    };
    span.record(&mut visitor);
}

fn record_values_into(recorded: &mut RecordedTelemetry, values: &Record<'_>) {
    let mut visitor = MapVisitor {
        target: &mut recorded.span_fields,
    };
    values.record(&mut visitor);
}

fn record_event_into(recorded: &mut RecordedTelemetry, event: &Event<'_>) {
    let mut fields = TestTelemetryEventMap::new();
    let mut visitor = MapVisitor {
        target: &mut fields,
    };
    event.record(&mut visitor);
    recorded.events.push(fields);
}

struct ThreadRoutingSubscriber {
    next_id: AtomicU64,
}

impl ThreadRoutingSubscriber {
    const fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1_u64),
        }
    }

    fn with_current_capture<F>(f: F)
    where
        F: FnOnce(&mut RecordedTelemetry),
    {
        let active = THREAD_TELEMETRY_CAPTURE.with(|slot| slot.borrow().clone());
        if let Some(state) = active {
            let mut guard = lock_unpoisoned(&state);
            f(&mut guard);
        }
    }
}

impl Subscriber for ThreadRoutingSubscriber {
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
        let raw_id = self.next_id.fetch_add(1_u64, Ordering::Relaxed).max(1_u64);
        Self::with_current_capture(|recorded| record_span_into(recorded, span));
        Id::from_u64(raw_id)
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        Self::with_current_capture(|recorded| record_values_into(recorded, values));
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        Self::with_current_capture(|recorded| record_event_into(recorded, event));
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct CaptureSubscriber {
    owner_thread: ThreadId,
    state: SharedTestTelemetry,
    next_id: AtomicU64,
}

impl CaptureSubscriber {
    fn with_owner_capture<F>(&self, f: F)
    where
        F: FnOnce(&mut RecordedTelemetry),
    {
        if thread::current().id() == self.owner_thread {
            let mut guard = lock_unpoisoned(&self.state);
            f(&mut guard);
        }
    }
}

impl Subscriber for CaptureSubscriber {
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
        let raw_id = self.next_id.fetch_add(1_u64, Ordering::Relaxed).max(1_u64);
        self.with_owner_capture(|recorded| record_span_into(recorded, span));
        Id::from_u64(raw_id)
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        self.with_owner_capture(|recorded| record_values_into(recorded, values));
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        self.with_owner_capture(|recorded| record_event_into(recorded, event));
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

pub(super) struct TelemetryCapture {
    _fallback_guard: Option<DefaultGuard>,
    previous_thread_capture: Option<SharedTestTelemetry>,
    used_global_routing: bool,
    state: SharedTestTelemetry,
}

impl TelemetryCapture {
    pub(super) fn install() -> Self {
        GLOBAL_TELEMETRY_INIT.call_once(|| {
            if tracing::subscriber::set_global_default(ThreadRoutingSubscriber::new()).is_ok() {
                GLOBAL_ROUTING_ACTIVE.store(true, Ordering::Release);
            }
        });
        let state = Arc::new(Mutex::new(RecordedTelemetry::default()));
        let capture = if GLOBAL_ROUTING_ACTIVE.load(Ordering::Acquire) {
            let previous_thread_capture =
                THREAD_TELEMETRY_CAPTURE.with(|slot| slot.borrow_mut().replace(Arc::clone(&state)));
            Self {
                _fallback_guard: None,
                previous_thread_capture,
                used_global_routing: true,
                state,
            }
        } else {
            let subscriber = CaptureSubscriber {
                owner_thread: thread::current().id(),
                state: Arc::clone(&state),
                next_id: AtomicU64::new(1_u64),
            };
            let guard = tracing::subscriber::set_default(subscriber);
            Self {
                _fallback_guard: Some(guard),
                previous_thread_capture: None,
                used_global_routing: false,
                state,
            }
        };
        tracing::callsite::rebuild_interest_cache();
        capture
    }

    pub(super) fn snapshot(&self) -> RecordedTelemetry {
        lock_unpoisoned(&self.state).clone()
    }
}

impl Drop for TelemetryCapture {
    fn drop(&mut self) {
        if self.used_global_routing {
            let previous = self.previous_thread_capture.take();
            THREAD_TELEMETRY_CAPTURE.with(|slot| {
                *slot.borrow_mut() = previous;
            });
        }
        let mut guard = lock_unpoisoned(&self.state);
        guard.span_names.clear();
        guard.span_fields.clear();
        guard.events.clear();
    }
}
