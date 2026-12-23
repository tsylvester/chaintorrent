//! Shared `#[cfg(test)]` process-global thread-routing `tracing` span/event collector, canned queue [`IStoragePort`],
//! and ready-future polling helper.

#![allow(clippy::expect_used)]

use std::cell::RefCell;
use std::fmt::Debug;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Dispatch, Event, Metadata, Subscriber};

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

static GLOBAL_SUBSCRIBER_INSTALLED: OnceLock<bool> = OnceLock::new();
static NEXT_SPAN_ID: AtomicU64 = AtomicU64::new(2);

thread_local! {
    static THREAD_TELEMETRY: RefCell<Option<CapturedTelemetry>> = const { RefCell::new(None) };
}

struct ThreadRoutingSubscriber;

impl Subscriber for ThreadRoutingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        THREAD_TELEMETRY.with(|slot| slot.borrow().is_some())
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let armed = THREAD_TELEMETRY.with(|slot| {
            if let Some(telemetry) = slot.borrow().as_ref() {
                let mut visitor = FieldCollector::default();
                span.record(&mut visitor);
                telemetry
                    .spans
                    .lock()
                    .expect("telemetry spans mutex must not poison")
                    .push(CapturedSpan {
                        name: String::from(span.metadata().name()),
                        fields: visitor.rendered,
                    });
                true
            } else {
                false
            }
        });
        if armed {
            Id::from_u64(NEXT_SPAN_ID.fetch_add(1, Ordering::Relaxed))
        } else {
            Id::from_u64(1)
        }
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        THREAD_TELEMETRY.with(|slot| {
            if let Some(telemetry) = slot.borrow().as_ref() {
                let mut visitor = FieldCollector::default();
                event.record(&mut visitor);
                telemetry
                    .events
                    .lock()
                    .expect("telemetry events mutex must not poison")
                    .push(CapturedEvent {
                        fields: visitor.rendered,
                    });
            }
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct TelemetryScopeGuard {
    _fallback_default: Option<tracing::subscriber::DefaultGuard>,
    previous: Option<CapturedTelemetry>,
}

impl Drop for TelemetryScopeGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        THREAD_TELEMETRY.with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}

pub(super) fn with_captured_telemetry<T>(run: impl FnOnce() -> T) -> (T, CapturedTelemetry) {
    let global_installed = *GLOBAL_SUBSCRIBER_INSTALLED.get_or_init(|| {
        let installed =
            tracing::dispatcher::set_global_default(Dispatch::new(ThreadRoutingSubscriber)).is_ok();
        tracing::callsite::rebuild_interest_cache();
        installed
    });
    let fallback_default = if global_installed {
        None
    } else {
        let guard = tracing::subscriber::set_default(ThreadRoutingSubscriber);
        tracing::callsite::rebuild_interest_cache();
        Some(guard)
    };
    tracing::callsite::rebuild_interest_cache();

    let telemetry = CapturedTelemetry::default();
    let previous = THREAD_TELEMETRY.with(|slot| slot.borrow_mut().replace(telemetry.clone()));
    let _scope_guard = TelemetryScopeGuard {
        _fallback_default: fallback_default,
        previous,
    };
    let output = run();
    drop(_scope_guard);
    (output, telemetry)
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
