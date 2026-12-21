//! Armed, thread-routed process-global `tracing` capture harness for [`super`] unit tests.

use std::cell::RefCell;
use std::fmt::Debug;
use std::marker::PhantomData;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::{DefaultGuard, Interest};
use tracing::{Event, Metadata, Subscriber};

const UNARMED_SPAN_ID: u64 = 1;
const MAX_RECORDED_TELEMETRY_ENTRIES: usize = 64;

static GLOBAL_SUBSCRIBER_INSTALLED: OnceLock<bool> = OnceLock::new();
static NEXT_SPAN_ID: AtomicU64 = AtomicU64::new(2);

thread_local! {
    static THREAD_TELEMETRY_STORE: RefCell<Option<TelemetryStore>> = const { RefCell::new(None) };
}

pub(super) struct RecordedField {
    pub(super) name: String,
    pub(super) value: String,
}

pub(super) struct RecordedSpan {
    pub(super) name: String,
    pub(super) fields: Vec<RecordedField>,
}

#[derive(Default)]
pub(super) struct TelemetryStore {
    pub(super) spans: Vec<RecordedSpan>,
    pub(super) events: Vec<Vec<RecordedField>>,
}

#[derive(Default)]
struct FieldCollector {
    fields: Vec<RecordedField>,
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields.push(RecordedField {
            name: field.name().to_owned(),
            value: value.to_owned(),
        });
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields.push(RecordedField {
            name: field.name().to_owned(),
            value: value.to_string(),
        });
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields.push(RecordedField {
            name: field.name().to_owned(),
            value: value.to_string(),
        });
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.fields.push(RecordedField {
            name: field.name().to_owned(),
            value: format!("{value:?}"),
        });
    }
}

struct ThreadRoutedTelemetrySubscriber;

fn is_current_thread_armed() -> bool {
    THREAD_TELEMETRY_STORE.with(|slot| slot.try_borrow().is_ok_and(|guard| guard.is_some()))
}

impl Subscriber for ThreadRoutedTelemetrySubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        is_current_thread_armed()
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        if !is_current_thread_armed() {
            return Id::from_u64(UNARMED_SPAN_ID);
        }
        let mut collector = FieldCollector::default();
        span.record(&mut collector);
        let name = span.metadata().name().to_owned();
        THREAD_TELEMETRY_STORE.with(|slot| {
            if let Ok(mut guard) = slot.try_borrow_mut()
                && let Some(store) = guard.as_mut()
                && store.spans.len() < MAX_RECORDED_TELEMETRY_ENTRIES
            {
                store.spans.push(RecordedSpan {
                    name,
                    fields: collector.fields,
                });
            }
        });
        let raw_id = NEXT_SPAN_ID.fetch_add(1, Ordering::Relaxed);
        Id::from_u64(if raw_id == 0 { 2 } else { raw_id })
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !is_current_thread_armed() {
            return;
        }
        let mut collector = FieldCollector::default();
        event.record(&mut collector);
        THREAD_TELEMETRY_STORE.with(|slot| {
            if let Ok(mut guard) = slot.try_borrow_mut()
                && let Some(store) = guard.as_mut()
                && store.events.len() < MAX_RECORDED_TELEMETRY_ENTRIES
            {
                store.events.push(collector.fields);
            }
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

pub(super) struct TelemetryCaptureGuard {
    _fallback_default_guard: Option<DefaultGuard>,
    _not_send: PhantomData<*const ()>,
}

impl TelemetryCaptureGuard {
    pub(super) fn arm() -> Self {
        let global_installed = *GLOBAL_SUBSCRIBER_INSTALLED.get_or_init(|| {
            tracing::subscriber::set_global_default(ThreadRoutedTelemetrySubscriber).is_ok()
        });
        let fallback_default_guard = (!global_installed)
            .then(|| tracing::subscriber::set_default(ThreadRoutedTelemetrySubscriber));
        THREAD_TELEMETRY_STORE.with(|slot| {
            let _ = slot.borrow_mut().replace(TelemetryStore::default());
        });
        tracing::callsite::rebuild_interest_cache();
        Self {
            _fallback_default_guard: fallback_default_guard,
            _not_send: PhantomData,
        }
    }

    pub(super) fn finish(self) -> TelemetryStore {
        let recorded = THREAD_TELEMETRY_STORE
            .with(|slot| slot.borrow_mut().take())
            .unwrap_or_default();
        drop(self);
        recorded
    }
}

impl Drop for TelemetryCaptureGuard {
    fn drop(&mut self) {
        THREAD_TELEMETRY_STORE.with(|slot| {
            let _ = slot.borrow_mut().take();
        });
    }
}
