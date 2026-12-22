//! Test-only scripted [`IDeliveryStagePort`] test doubles, dummy member errors, and process-global thread-routing `tracing` span/event capture subscriber for [`super`].

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
};
use tracing::dispatcher::Dispatch;
use tracing::level_filters::LevelFilter;
use tracing::subscriber::Interest;

use crate::declaration::{DeliveryStageCrashRepetitionBehavior, DeliveryStageOperationKind};
use crate::port::{
    DeliveryStagePortFuture, DeliveryStagePortParams, DeliveryStagePortPayload,
    DeliveryStagePortReturn, DeliveryStageSettlementQuery, DeliveryStageSettlementQueryFuture,
    DeliveryStageSettlementQueryReturn, IDeliveryStagePort,
};

use super::interface::{
    DeliveryStageReconcileError, DeliveryStageReconcileOutcome, ReconciledAbsentRecord,
};
use super::mock::{build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload};
use super::telemetry::{
    ReconcileInstrumentationMeta, emit_lease_reclaimed_event, emit_lease_renewed_event,
    emit_rerun_admitted_event, instrument_reconcile_future, make_reconcile_span,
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

const NON_RECORDING_SPAN_ID: u64 = u64::MAX;
const MAX_CALLSITE_WARMUP_ATTEMPTS: u16 = 256_u16;

static GLOBAL_CAPTURE_SUBSCRIBER: OnceLock<bool> = OnceLock::new();
static FALLBACK_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

struct ThreadCaptureSlot {
    next_span_id: u64,
    data: Arc<Mutex<CapturedTelemetry>>,
}

thread_local! {
    static ACTIVE_THREAD_TELEMETRY: RefCell<Option<ThreadCaptureSlot>> =
        const { RefCell::new(None) };
}

fn is_current_thread_capturing() -> bool {
    ACTIVE_THREAD_TELEMETRY.with(|slot| slot.borrow().is_some())
}

struct ThreadTelemetryCaptureGuard;

impl ThreadTelemetryCaptureGuard {
    fn activate() -> (Self, Arc<Mutex<CapturedTelemetry>>) {
        let data = Arc::new(Mutex::new(CapturedTelemetry::default()));
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut guard = slot.borrow_mut();
            assert!(
                guard.is_none(),
                "nested with_captured_telemetry capture on the same thread is unsupported"
            );
            *guard = Some(ThreadCaptureSlot {
                next_span_id: 1_u64,
                data: Arc::clone(&data),
            });
        });
        (Self, data)
    }
}

impl Drop for ThreadTelemetryCaptureGuard {
    fn drop(&mut self) {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

struct ThreadRoutingCaptureSubscriber;

impl tracing::Subscriber for ThreadRoutingCaptureSubscriber {
    fn register_callsite(&self, _metadata: &'static tracing::Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        if !is_current_thread_capturing() {
            return tracing::span::Id::from_u64(NON_RECORDING_SPAN_ID);
        }
        let mut collector = FieldCollector(BTreeMap::new());
        span.record(&mut collector);
        let name = span.metadata().name().to_owned();
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return tracing::span::Id::from_u64(NON_RECORDING_SPAN_ID);
            };
            let id = state.next_span_id;
            assert_ne!(
                id, NON_RECORDING_SPAN_ID,
                "captured span counter reached reserved NON_RECORDING_SPAN_ID"
            );
            state.next_span_id = state.next_span_id.saturating_add(1_u64);
            state
                .data
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .spans
                .push((name, collector.0));
            tracing::span::Id::from_u64(id)
        })
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if !is_current_thread_capturing() {
            return;
        }
        let mut collector = FieldCollector(BTreeMap::new());
        event.record(&mut collector);
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let borrow = slot.borrow();
            if let Some(state) = borrow.as_ref() {
                state
                    .data
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .events
                    .push(collector.0);
            }
        });
    }

    fn enter(&self, span: &tracing::span::Id) {
        if span.into_u64() == NON_RECORDING_SPAN_ID {
            return;
        }
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let borrow = slot.borrow();
            if let Some(state) = borrow.as_ref() {
                let mut guard = state.data.lock().unwrap_or_else(PoisonError::into_inner);
                guard.active_entered_spans = guard.active_entered_spans.saturating_add(1_usize);
            }
        });
    }

    fn exit(&self, span: &tracing::span::Id) {
        if span.into_u64() == NON_RECORDING_SPAN_ID {
            return;
        }
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let borrow = slot.borrow();
            if let Some(state) = borrow.as_ref() {
                let mut guard = state.data.lock().unwrap_or_else(PoisonError::into_inner);
                guard.active_entered_spans = guard.active_entered_spans.saturating_sub(1_usize);
            }
        });
    }
}

fn install_global_capture_subscriber() -> bool {
    *GLOBAL_CAPTURE_SUBSCRIBER.get_or_init(|| {
        let global_installed =
            tracing::dispatcher::set_global_default(Dispatch::new(ThreadRoutingCaptureSubscriber))
                .is_ok();
        let params = build_delivery_stage_reconcile_params(Default::default());
        let payload = build_delivery_stage_reconcile_payload(Default::default());
        let token1 = FencingToken::initial();
        let token2 = token1.advance().expect("warmup token 2");
        let mut warmed_up = false;
        for _ in 0_u16..MAX_CALLSITE_WARMUP_ATTEMPTS {
            let _fallback_lock = (!global_installed).then(|| {
                FALLBACK_CAPTURE_LOCK
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
            });
            let _local_guard = (!global_installed)
                .then(|| tracing::subscriber::set_default(ThreadRoutingCaptureSubscriber));
            let (capture_guard, data) = ThreadTelemetryCaptureGuard::activate();
            tracing::callsite::rebuild_interest_cache();

            let ok_span = make_reconcile_span(&params, &payload);
            let _ = poll_ready(instrument_reconcile_future(
                ReconcileInstrumentationMeta {
                    span: ok_span,
                    delivery_member_id: "settlement_delivery",
                    store_member_id: "redb",
                    operation_kind: "mint",
                    started_at: Instant::now(),
                },
                Box::pin(std::future::ready(Ok(
                    DeliveryStageReconcileOutcome::RecordAbsentInStore(ReconciledAbsentRecord {
                        stage_key: payload.idempotency_key,
                        operation_kind: DeliveryStageOperationKind::Mint,
                    }),
                ))),
            ));
            let err_span = make_reconcile_span(&params, &payload);
            let _ = poll_ready(instrument_reconcile_future(
                ReconcileInstrumentationMeta {
                    span: err_span,
                    delivery_member_id: "settlement_delivery",
                    store_member_id: "redb",
                    operation_kind: "mint",
                    started_at: Instant::now(),
                },
                Box::pin(std::future::ready(Err(
                    DeliveryStageReconcileError::ZeroReconcileStartTimestamp,
                ))),
            ));
            emit_lease_reclaimed_event(5_000_u64, token1, token2, 1_700_000_005_000_u64);
            emit_lease_renewed_event(5_000_u64, token2, 1_700_000_010_000_u64);
            emit_rerun_admitted_event(
                DeliveryStageOperationKind::Mint,
                DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease,
                token2,
            );

            drop(capture_guard);
            let captured = data.lock().unwrap_or_else(PoisonError::into_inner);
            let saw_ok = captured
                .events
                .iter()
                .any(|ev| ev.get("outcome").map(String::as_str) == Some("ok"));
            let saw_err = captured
                .events
                .iter()
                .any(|ev| ev.get("outcome").map(String::as_str) == Some("err"));
            let lease_events = captured
                .events
                .iter()
                .filter(|ev| {
                    ev.get("governed_setting").map(String::as_str)
                        == Some("timing_policy.lease_duration_millis")
                })
                .count();
            let saw_rerun = captured.events.iter().any(|ev| {
                ev.get("governed_setting").map(String::as_str)
                    == Some("reconcile.admit_crash_repetition_rerun")
            });
            if captured.spans.len() == 2_usize
                && saw_ok
                && saw_err
                && lease_events == 2_usize
                && saw_rerun
            {
                warmed_up = true;
                break;
            }
            std::thread::yield_now();
        }
        tracing::callsite::rebuild_interest_cache();
        assert!(
            warmed_up,
            "delivery_stage_reconcile tracing callsites must finish registration warmup"
        );
        global_installed
    })
}

pub(super) fn with_captured_telemetry<T>(
    f: impl FnOnce() -> T,
) -> (T, Arc<Mutex<CapturedTelemetry>>) {
    let global_installed = install_global_capture_subscriber();
    let _fallback_lock = (!global_installed).then(|| {
        FALLBACK_CAPTURE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    });
    let _local_guard = (!global_installed).then(|| {
        let guard = tracing::subscriber::set_default(ThreadRoutingCaptureSubscriber);
        tracing::callsite::rebuild_interest_cache();
        guard
    });
    let (capture_guard, data) = ThreadTelemetryCaptureGuard::activate();
    let out = f();
    drop(capture_guard);
    (out, data)
}
