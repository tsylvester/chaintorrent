//! Test-only scripted [`IDeliveryStagePort`] test doubles, dummy member errors, and `tracing` span/event capture subscriber for [`super`].

use std::collections::{BTreeMap, VecDeque};
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
};

use crate::declaration::DeliveryStageOperationKind;
use crate::port::{
    DeliveryStagePortFuture, DeliveryStagePortParams, DeliveryStagePortPayload,
    DeliveryStagePortReturn, DeliveryStageSettlementQuery, DeliveryStageSettlementQueryFuture,
    DeliveryStageSettlementQueryReturn, IDeliveryStagePort,
};

pub(super) fn nonzero_ts(millis: u64) -> NonZeroU64 {
    NonZeroU64::new(millis).expect("test timestamp must be nonzero")
}

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected synchronous ready future in unit test"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DummyDeliveryMemberError {
    pub(super) sentinel: &'static str,
}

impl Display for DummyDeliveryMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "dummy delivery member error: {}", self.sentinel)
    }
}

impl std::error::Error for DummyDeliveryMemberError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DummyStoreMemberError {
    pub(super) sentinel: &'static str,
}

impl Display for DummyStoreMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "dummy store member error: {}", self.sentinel)
    }
}

impl std::error::Error for DummyStoreMemberError {}

pub(super) struct RecordedInspectCall {
    pub(super) _params: DeliveryStagePortParams,
    pub(super) _query: DeliveryStageSettlementQuery,
}

pub(super) struct RecordedInvokeCall {
    pub(super) _params: DeliveryStagePortParams,
    pub(super) _idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) _fencing_token: Option<FencingToken>,
    pub(super) _input_fingerprint: Option<InputFingerprint>,
    pub(super) _operation_kind: DeliveryStageOperationKind,
}

pub(super) struct ScriptedDeliveryPortState {
    pub(super) inspect_responses: VecDeque<DeliveryStageSettlementQueryReturn>,
    pub(super) invoke_responses: VecDeque<DeliveryStagePortReturn>,
    pub(super) inspect_calls: Vec<RecordedInspectCall>,
    pub(super) invoke_calls: Vec<RecordedInvokeCall>,
    pub(super) inspect_pending_forever: bool,
}

impl ScriptedDeliveryPortState {
    pub(super) fn new() -> Self {
        Self {
            inspect_responses: VecDeque::new(),
            invoke_responses: VecDeque::new(),
            inspect_calls: Vec::new(),
            invoke_calls: Vec::new(),
            inspect_pending_forever: false,
        }
    }
}

pub(super) struct ScriptedDeliveryPort {
    pub(super) state: Arc<Mutex<ScriptedDeliveryPortState>>,
}

impl ScriptedDeliveryPort {
    pub(super) fn new() -> (Self, Arc<Mutex<ScriptedDeliveryPortState>>) {
        let state = Arc::new(Mutex::new(ScriptedDeliveryPortState::new()));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl IDeliveryStagePort for ScriptedDeliveryPort {
    fn invoke<'a>(
        &'a self,
        params: DeliveryStagePortParams,
        payload: DeliveryStagePortPayload,
    ) -> DeliveryStagePortFuture<'a> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let mut guard = state.lock().expect("scripted delivery port lock");
            let op = match &payload.envelope {
                crate::port::DeliveryStageInvocationEnvelope::ResumeByKey(req) => {
                    req.operation_kind
                }
                crate::port::DeliveryStageInvocationEnvelope::Fresh(_) => {
                    panic!("reconcile_delivery_stage must never send Fresh envelopes")
                }
            };
            guard.invoke_calls.push(RecordedInvokeCall {
                _params: params,
                _idempotency_key: payload.idempotency_key,
                _fencing_token: payload.fencing_token,
                _input_fingerprint: payload.input_fingerprint,
                _operation_kind: op,
            });
            guard
                .invoke_responses
                .pop_front()
                .expect("unexpected IDeliveryStagePort::invoke call without scripted response")
        })
    }

    fn inspect_settlement<'a>(
        &'a self,
        params: DeliveryStagePortParams,
        payload: DeliveryStageSettlementQuery,
    ) -> DeliveryStageSettlementQueryFuture<'a> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let pending_forever = {
                let mut guard = state.lock().expect("scripted delivery port lock");
                guard.inspect_calls.push(RecordedInspectCall {
                    _params: params,
                    _query: payload,
                });
                guard.inspect_pending_forever
            };
            if pending_forever {
                std::future::pending::<()>().await;
            }
            let mut guard = state.lock().expect("scripted delivery port lock");
            guard.inspect_responses.pop_front().expect(
                "unexpected IDeliveryStagePort::inspect_settlement without scripted response",
            )
        })
    }
}

#[derive(Debug, Default)]
pub(super) struct CapturedTelemetry {
    pub(super) spans: Vec<(String, BTreeMap<String, String>)>,
    pub(super) events: Vec<BTreeMap<String, String>>,
    pub(super) active_entered_spans: usize,
}

struct FieldCollector(BTreeMap<String, String>);

impl tracing::field::Visit for FieldCollector {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }
}

pub(super) struct CaptureSubscriber {
    pub(super) data: Arc<Mutex<CapturedTelemetry>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl CaptureSubscriber {
    pub(super) fn new() -> (Self, Arc<Mutex<CapturedTelemetry>>) {
        let data = Arc::new(Mutex::new(CapturedTelemetry::default()));
        (
            Self {
                data: Arc::clone(&data),
                next_id: std::sync::atomic::AtomicU64::new(1),
            },
            data,
        )
    }
}

impl tracing::Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut collector = FieldCollector(BTreeMap::new());
        span.record(&mut collector);
        self.data
            .lock()
            .expect("telemetry lock")
            .spans
            .push((span.metadata().name().to_owned(), collector.0));
        tracing::span::Id::from_u64(id)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut collector = FieldCollector(BTreeMap::new());
        event.record(&mut collector);
        self.data
            .lock()
            .expect("telemetry lock")
            .events
            .push(collector.0);
    }

    fn enter(&self, _span: &tracing::span::Id) {
        let mut guard = self.data.lock().expect("telemetry lock");
        guard.active_entered_spans = guard.active_entered_spans.saturating_add(1);
    }

    fn exit(&self, _span: &tracing::span::Id) {
        let mut guard = self.data.lock().expect("telemetry lock");
        guard.active_entered_spans = guard.active_entered_spans.saturating_sub(1);
    }
}

pub(super) fn with_captured_telemetry<T>(
    f: impl FnOnce() -> T,
) -> (T, Arc<Mutex<CapturedTelemetry>>) {
    let (subscriber, data) = CaptureSubscriber::new();
    let out = tracing::subscriber::with_default(subscriber, f);
    (out, data)
}
