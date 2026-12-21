//! Thread-isolated workspace `tracing` span and event capture subscriber for [`super`] unit tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use super::interface::{RedirectReconcileFuture, RedirectReconcileReturn};
use super::test_harness::poll_ready;

static TELEMETRY_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default)]
pub(super) struct TelemetryFields {
    pub(super) str_fields: BTreeMap<String, String>,
    pub(super) u64_fields: BTreeMap<String, u64>,
    pub(super) bool_fields: BTreeMap<String, bool>,
    pub(super) debug_fields: Vec<String>,
}

impl Visit for TelemetryFields {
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

impl TelemetryFields {
    pub(super) fn str_field(&self, key: &str) -> Option<&str> {
        self.str_fields.get(key).map(String::as_str)
    }

    pub(super) fn u64_field(&self, key: &str) -> Option<u64> {
        self.u64_fields.get(key).copied()
    }

    pub(super) fn contains_substring(&self, needle: &str) -> bool {
        self.str_fields.values().any(|v| v.contains(needle))
            || self.debug_fields.iter().any(|v| v.contains(needle))
    }
}

#[derive(Clone, Debug)]
pub(super) struct CapturedSpan {
    pub(super) name: String,
    pub(super) level: Level,
    pub(super) fields: TelemetryFields,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedEvent {
    pub(super) level: Level,
    pub(super) parent_span_id: Option<u64>,
    pub(super) fields: TelemetryFields,
}

pub(super) struct CapturedReconcile {
    pub(super) outcome: RedirectReconcileReturn,
    pub(super) spans: Vec<CapturedSpan>,
    pub(super) events: Vec<CapturedEvent>,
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

struct CaptureSubscriber {
    next_id: AtomicU64,
    spans: Mutex<BTreeMap<u64, CapturedSpan>>,
    active_stack: Mutex<Vec<u64>>,
    events: Mutex<Vec<CapturedEvent>>,
}

impl CaptureSubscriber {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(BTreeMap::new()),
            active_stack: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        }
    }
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let mut fields = TelemetryFields::default();
        span.record(&mut fields);
        self.spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                CapturedSpan {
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
        let mut fields = TelemetryFields::default();
        event.record(&mut fields);
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(CapturedEvent {
                level: *event.metadata().level(),
                parent_span_id,
                fields,
            });
    }

    fn enter(&self, span: &Id) {
        let raw = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&raw)
        {
            entry.enter_count = entry.enter_count.saturating_add(1);
        }
        self.active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(raw);
    }

    fn exit(&self, span: &Id) {
        let raw = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&raw)
        {
            entry.exit_count = entry.exit_count.saturating_add(1);
        }
        let _ = self
            .active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
    }
}

fn ensure_global_anchor() {
    static ANCHOR: OnceLock<()> = OnceLock::new();
    let _ = ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleSubscriber);
        tracing::callsite::rebuild_interest_cache();
    });
}

pub(super) fn capture_reconcile<'a>(
    make_future: impl FnOnce() -> RedirectReconcileFuture<'a>,
) -> Result<CapturedReconcile, String> {
    let _guard = TELEMETRY_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    ensure_global_anchor();
    let sub = Arc::new(CaptureSubscriber::new());
    let outcome = tracing::subscriber::with_default(sub.clone(), || {
        tracing::callsite::rebuild_interest_cache();
        poll_ready(make_future())
    })?;
    let active_empty = sub
        .active_stack
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_empty();
    if !active_empty {
        return Err("tracing span stack was not empty after reconcile future resolved".to_owned());
    }
    let spans: Vec<CapturedSpan> = sub
        .spans
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
        .cloned()
        .collect();
    for span in &spans {
        if span.enter_count == 0 || span.enter_count != span.exit_count {
            return Err(format!(
                "span `{}` had unbalanced enter/exit counts ({} vs {})",
                span.name, span.enter_count, span.exit_count
            ));
        }
        if span.name == "redirect_reconcile" && span.level != Level::INFO {
            return Err(format!(
                "redirect_reconcile span had unexpected level {:?}",
                span.level
            ));
        }
    }
    let events = sub
        .events
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    for event in &events {
        if event.parent_span_id.is_none() && event.fields.str_field("governed_setting").is_some() {
            return Err(format!(
                "lease event at level {:?} emitted outside active span",
                event.level
            ));
        }
    }
    Ok(CapturedReconcile {
        outcome,
        spans,
        events,
    })
}
