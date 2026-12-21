//! Shared thread-scoped `tracing` subscriber capture harness for [`super::read_quorum_view`] telemetry unit tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Dispatch, Event, Level, Metadata, Subscriber};

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedFields {
    pub(super) strings: BTreeMap<String, String>,
    pub(super) u64s: BTreeMap<String, u64>,
    pub(super) bools: BTreeMap<String, bool>,
}

impl Visit for CapturedFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.strings
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64s.insert(field.name().to_owned(), value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.bools.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.strings
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

#[derive(Clone, Debug)]
pub(super) struct CapturedSpan {
    pub(super) target: String,
    pub(super) fields: CapturedFields,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedEvent {
    pub(super) target: String,
    pub(super) level: Level,
    pub(super) fields: CapturedFields,
}

struct IdleSubscriber;

impl Subscriber for IdleSubscriber {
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

pub(super) struct CaptureSubscriber {
    next_id: AtomicU64,
    pub(super) spans: Mutex<Vec<CapturedSpan>>,
    pub(super) events: Mutex<Vec<CapturedEvent>>,
}

impl CaptureSubscriber {
    pub(super) fn new() -> Arc<Self> {
        static ANCHOR: OnceLock<Dispatch> = OnceLock::new();
        let _ = ANCHOR.get_or_init(|| {
            let _ = tracing::subscriber::set_global_default(IdleSubscriber);
            Dispatch::new(IdleSubscriber)
        });
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }
}

const MAX_CAPTURED_RECORDS: usize = 256;

impl Subscriber for CaptureSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut fields = CapturedFields::default();
        span.record(&mut fields);
        let mut guard = self.spans.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() < MAX_CAPTURED_RECORDS {
            guard.push(CapturedSpan {
                target: span.metadata().target().to_owned(),
                fields,
            });
        }
        Id::from_u64(id)
    }
    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut fields = CapturedFields::default();
        event.record(&mut fields);
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() < MAX_CAPTURED_RECORDS {
            guard.push(CapturedEvent {
                target: event.metadata().target().to_owned(),
                level: *event.metadata().level(),
                fields,
            });
        }
    }
    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

pub(super) static TELEMETRY_LOCK: Mutex<()> = Mutex::new(());
