//! Shared ready-future poller and `tracing` telemetry capture subscriber for [`super`] unit tests.

use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::{self, ThreadId};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::DefaultGuard;
use tracing::{Event, Metadata, Subscriber};

use crate::error::OperatorEscalationError;

pub(super) fn assert_member_error<E: Error + PartialEq + std::fmt::Debug + 'static>(
    actual: &OperatorEscalationError,
    expected_outer: &OperatorEscalationError,
    expected_member: &E,
) {
    assert_eq!(actual, expected_outer);
    assert_eq!(
        actual.downcast_member_source_ref::<E>(),
        Some(expected_member)
    );
    assert_eq!(
        actual.source().and_then(|s| s.downcast_ref::<E>()),
        Some(expected_member)
    );
}

pub(super) fn poll_ready_future<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory substitute future unexpectedly returned Poll::Pending"),
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct RecordedTelemetry {
    pub(super) span_names: Vec<String>,
    pub(super) span_fields: BTreeMap<String, String>,
    pub(super) events: Vec<BTreeMap<String, String>>,
}

impl RecordedTelemetry {
    pub(super) fn has_setting_event(&self, setting: &str) -> bool {
        self.events
            .iter()
            .any(|event| event.get("setting").map(String::as_str) == Some(setting))
    }
}

struct MapFieldVisitor<'a> {
    target: &'a mut BTreeMap<String, String>,
}

impl Visit for MapFieldVisitor<'_> {
    fn record_u64(&mut self, field: &Field, value: u64) {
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

struct TelemetryCaptureSubscriber {
    owner_thread: ThreadId,
    state: Arc<Mutex<RecordedTelemetry>>,
    next_id: AtomicUsize,
}

impl Subscriber for TelemetryCaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let raw_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let non_zero = u64::try_from(raw_id.max(1)).unwrap_or(1_u64);
        if thread::current().id() == self.owner_thread {
            let mut guard = match self.state.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.span_names.push(span.metadata().name().to_owned());
            let mut visitor = MapFieldVisitor {
                target: &mut guard.span_fields,
            };
            span.record(&mut visitor);
        }
        Id::from_u64(non_zero)
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        if thread::current().id() == self.owner_thread {
            let mut guard = match self.state.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            let mut visitor = MapFieldVisitor {
                target: &mut guard.span_fields,
            };
            values.record(&mut visitor);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if thread::current().id() == self.owner_thread {
            let mut guard = match self.state.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            let mut fields = BTreeMap::new();
            let mut visitor = MapFieldVisitor {
                target: &mut fields,
            };
            event.record(&mut visitor);
            guard.events.push(fields);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct ThreadTelemetryGuard {
    _subscriber_guard: DefaultGuard,
    _capture_lock: std::sync::MutexGuard<'static, ()>,
    state: Arc<Mutex<RecordedTelemetry>>,
}

static TELEMETRY_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

impl ThreadTelemetryGuard {
    fn install() -> Self {
        let capture_lock = match TELEMETRY_CAPTURE_LOCK.lock() {
            Ok(locked) => locked,
            Err(poisoned) => poisoned.into_inner(),
        };
        let state = Arc::new(Mutex::new(RecordedTelemetry::default()));
        let subscriber = TelemetryCaptureSubscriber {
            owner_thread: thread::current().id(),
            state: Arc::clone(&state),
            next_id: AtomicUsize::new(1),
        };
        let subscriber_guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        Self {
            _subscriber_guard: subscriber_guard,
            _capture_lock: capture_lock,
            state,
        }
    }

    fn snapshot(&self) -> RecordedTelemetry {
        match self.state.lock() {
            Ok(locked) => locked.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

pub(super) struct PolledWithTelemetry<T> {
    pub(super) output: T,
    pub(super) telemetry: RecordedTelemetry,
}

pub(super) fn poll_future_with_telemetry<F, T>(
    make_future: impl FnOnce() -> F,
) -> PolledWithTelemetry<T>
where
    F: Future<Output = T>,
{
    let telemetry_guard = ThreadTelemetryGuard::install();
    let future = make_future();
    let output = poll_ready_future(future);
    let telemetry = telemetry_guard.snapshot();
    drop(telemetry_guard);
    PolledWithTelemetry { output, telemetry }
}
