//! Poll-scoped future executor and thread-isolated `tracing` capture harness for [`super`] unit tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::ConsumptionStagePayload;
use crate::port::ConsumptionStageCallReturn;

use super::call_consumption_stage;
use super::interface::{ConsumptionStageCallDeps, ConsumptionStageCallParams};

pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_024 {
        if let Poll::Ready(value) = pinned.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("test future exceeded 1_024 polls without resolving");
}

#[derive(Clone, Debug)]
pub(super) struct CapturedSpan {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedEvent {
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTelemetry {
    pub(super) spans: Vec<CapturedSpan>,
    pub(super) events: Vec<CapturedEvent>,
}

pub(super) struct TelemetryCapture<T> {
    pub(super) value: T,
    pub(super) telemetry: CapturedTelemetry,
}

#[derive(Default)]
struct FieldMapVisitor {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldMapVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

struct IdleInterestSubscriber;

impl Subscriber for IdleInterestSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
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

struct RecordingSubscriber {
    next_id: AtomicU64,
    telemetry: Arc<Mutex<CapturedTelemetry>>,
}

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        let mut visitor = FieldMapVisitor::default();
        attrs.record(&mut visitor);
        let mut guard = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.spans.push(CapturedSpan {
            name: attrs.metadata().name().to_owned(),
            fields: visitor.fields,
        });
        let raw = self.next_id.fetch_add(1, Ordering::Relaxed).max(1);
        Id::from_u64(raw)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldMapVisitor::default();
        event.record(&mut visitor);
        let mut guard = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.events.push(CapturedEvent {
            fields: visitor.fields,
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn ensure_global_idle_subscriber() {
    static GLOBAL_ANCHOR: OnceLock<()> = OnceLock::new();
    let _ = GLOBAL_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
    });
}

pub(super) fn capture_call_telemetry(
    deps: &ConsumptionStageCallDeps,
    params: ConsumptionStageCallParams,
    payload: ConsumptionStagePayload,
) -> TelemetryCapture<ConsumptionStageCallReturn> {
    ensure_global_idle_subscriber();
    let telemetry = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = RecordingSubscriber {
        next_id: AtomicU64::new(1),
        telemetry: Arc::clone(&telemetry),
    };
    let value = tracing::subscriber::with_default(subscriber, || {
        block_on_future(call_consumption_stage(deps, params, payload)).map_err(Box::new)
    })
    .map_err(|boxed| *boxed);
    let captured = telemetry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    TelemetryCapture {
        value,
        telemetry: captured,
    }
}
