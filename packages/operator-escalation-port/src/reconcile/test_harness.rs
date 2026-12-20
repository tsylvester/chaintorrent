//! Shared ready-future poller, `tracing` telemetry capture subscriber, and scripted port doubles for [`super`] unit tests.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::{self, ThreadId};

use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::DefaultGuard;
use tracing::{Event, Metadata, Subscriber};

use crate::port::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
    IOperatorEscalationPort, ReconcileIncidentFuture, ReconcileIncidentParams,
    ReconcileIncidentPayload, ReconcileIncidentReturn,
};

use super::interface::SharedOperatorEscalationPort;
use super::interface_outcomes::{
    InternalTelemetryEventMap, InternalTelemetryEventRef, PolledWithTelemetry,
    SharedRecordedTelemetryState,
};

pub(super) fn poll_ready_future<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory test future unexpectedly returned Poll::Pending"),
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

    pub(super) fn last_event(&self) -> InternalTelemetryEventRef<'_> {
        self.events.last()
    }
}

struct MapFieldVisitor<'a> {
    target: &'a mut InternalTelemetryEventMap,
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
    state: SharedRecordedTelemetryState,
    next_id: AtomicUsize,
}

impl TelemetryCaptureSubscriber {
    fn new(owner_thread: ThreadId, state: SharedRecordedTelemetryState) -> Self {
        Self {
            owner_thread,
            state,
            next_id: AtomicUsize::new(1),
        }
    }

    fn is_owner_thread(&self) -> bool {
        thread::current().id() == self.owner_thread
    }
}

impl Subscriber for TelemetryCaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let raw_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let non_zero = u64::try_from(raw_id.max(1)).unwrap_or(1_u64);
        if self.is_owner_thread() {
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
        if self.is_owner_thread() {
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
        if self.is_owner_thread() {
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
    state: Arc<Mutex<RecordedTelemetry>>,
}

impl ThreadTelemetryGuard {
    fn install() -> Self {
        let state = Arc::new(Mutex::new(RecordedTelemetry::default()));
        let subscriber =
            TelemetryCaptureSubscriber::new(thread::current().id(), Arc::clone(&state));
        let subscriber_guard = tracing::subscriber::set_default(subscriber);
        Self {
            _subscriber_guard: subscriber_guard,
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

pub(super) fn poll_future_with_telemetry<F, T>(future: F) -> PolledWithTelemetry<T>
where
    F: Future<Output = T>,
{
    let telemetry_guard = ThreadTelemetryGuard::install();
    let output = poll_ready_future(future);
    let captured = telemetry_guard.snapshot();
    drop(telemetry_guard);
    PolledWithTelemetry {
        output,
        telemetry: captured,
    }
}

pub(super) struct ScriptedEscalationPort {
    reconcile_calls: AtomicUsize,
    recorded_payloads: Mutex<Vec<ReconcileIncidentPayload>>,
    responses: Mutex<VecDeque<ReconcileIncidentReturn>>,
}

impl ScriptedEscalationPort {
    pub(super) fn new(responses: Vec<ReconcileIncidentReturn>) -> Self {
        Self {
            reconcile_calls: AtomicUsize::new(0),
            recorded_payloads: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        }
    }

    pub(super) fn handle(self: &Arc<Self>) -> SharedOperatorEscalationPort {
        let cloned: Arc<Self> = Arc::clone(self);
        cloned
    }

    pub(super) fn reconcile_call_count(&self) -> usize {
        self.reconcile_calls.load(Ordering::SeqCst)
    }

    pub(super) fn recorded_payloads(&self) -> Vec<ReconcileIncidentPayload> {
        self.recorded_payloads
            .lock()
            .expect("recorded_payloads lock unpoisoned")
            .clone()
    }
}

impl IOperatorEscalationPort for ScriptedEscalationPort {
    fn escalate_incident<'a>(
        &'a self,
        _params: EscalateIncidentParams,
        _payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        Box::pin(async { unreachable!("reconcile never invokes escalate_incident") })
    }

    fn reconcile_incident<'a>(
        &'a self,
        _params: ReconcileIncidentParams,
        payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        let _ = self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        self.recorded_payloads
            .lock()
            .expect("recorded_payloads lock unpoisoned")
            .push(payload);
        let outcome = self
            .responses
            .lock()
            .expect("responses lock unpoisoned")
            .pop_front()
            .expect("ScriptedEscalationPort had scripted response");
        Box::pin(async move { outcome })
    }
}

pub(super) struct ScriptedStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
}

impl ScriptedStorePort {
    pub(super) fn new(responses: Vec<IdempotencyStorePortReturn>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
        }
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        _payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let outcome = self
            .responses
            .lock()
            .expect("store responses lock unpoisoned")
            .pop_front()
            .expect("ScriptedStorePort had scripted response");
        Box::pin(async move { outcome })
    }
}
