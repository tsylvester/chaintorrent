//! Shared `#[cfg(test)]` `tracing` span/event collector, canned queue [`IStoragePort`], and ready-future polling helper.

#![allow(clippy::expect_used)]

use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::port::{
    IStoragePort, StorageCallFuture, StoragePayload, StoragePortParams, StoragePortReturn,
};

use super::interface::{BoxedSendTestFuture, RecordedPortInvocations};

#[derive(Clone, Debug)]
pub(super) struct CapturedField {
    pub(super) name: String,
    pub(super) value: String,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedSpan {
    pub(super) name: String,
    pub(super) fields: Vec<CapturedField>,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedEvent {
    pub(super) fields: Vec<CapturedField>,
}

#[derive(Default)]
struct FieldCollector {
    rendered: Vec<CapturedField>,
}

impl Visit for FieldCollector {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.rendered.push(CapturedField {
            name: String::from(field.name()),
            value: value.to_string(),
        });
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.rendered.push(CapturedField {
            name: String::from(field.name()),
            value: format!("{value:?}"),
        });
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.rendered.push(CapturedField {
            name: String::from(field.name()),
            value: String::from(value),
        });
    }
}

#[derive(Clone, Default)]
pub(super) struct CapturedTelemetry {
    pub(super) spans: Arc<Mutex<Vec<CapturedSpan>>>,
    pub(super) events: Arc<Mutex<Vec<CapturedEvent>>>,
}

impl CapturedTelemetry {
    pub(super) fn rendered_summary(&self) -> String {
        let mut out = String::new();
        for span in self.spans.lock().expect("spans mutex").iter() {
            out.push_str(&span.name);
            for field in &span.fields {
                out.push(' ');
                out.push_str(&field.name);
                out.push('=');
                out.push_str(&field.value);
            }
            out.push('\n');
        }
        for event in self.events.lock().expect("events mutex").iter() {
            for field in &event.fields {
                out.push(' ');
                out.push_str(&field.name);
                out.push('=');
                out.push_str(&field.value);
            }
            out.push('\n');
        }
        out
    }
}

pub(super) struct RecordingSubscriber {
    next_id: AtomicU64,
    telemetry: CapturedTelemetry,
}

impl RecordingSubscriber {
    pub(super) fn new(telemetry: CapturedTelemetry) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            telemetry,
        }
    }
}

impl Subscriber for RecordingSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut visitor = FieldCollector::default();
        span.record(&mut visitor);
        self.telemetry
            .spans
            .lock()
            .expect("telemetry spans mutex must not poison")
            .push(CapturedSpan {
                name: String::from(span.metadata().name()),
                fields: visitor.rendered,
            });
        Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldCollector::default();
        event.record(&mut visitor);
        self.telemetry
            .events
            .lock()
            .expect("telemetry events mutex must not poison")
            .push(CapturedEvent {
                fields: visitor.rendered,
            });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

pub(super) struct QueueStoragePort {
    pub(super) invocations: RecordedPortInvocations,
    outcomes: Mutex<Vec<StoragePortReturn>>,
}

impl QueueStoragePort {
    pub(super) fn with_outcomes(outcomes: Vec<StoragePortReturn>) -> Self {
        Self {
            invocations: Arc::new(Mutex::new(Vec::new())),
            outcomes: Mutex::new(outcomes),
        }
    }
}

impl IStoragePort for QueueStoragePort {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        _payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        Box::pin(async move {
            self.invocations
                .lock()
                .expect("invocations mutex must not poison")
                .push(params);
            self.outcomes
                .lock()
                .expect("outcomes mutex must not poison")
                .remove(0)
        })
    }
}

pub(super) fn poll_ready<T>(mut fut: BoxedSendTestFuture<'_, T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match std::future::Future::poll(fut.as_mut(), &mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("ready in-memory test future must resolve on first poll"),
    }
}
