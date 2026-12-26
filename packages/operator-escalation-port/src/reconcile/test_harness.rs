//! Shared ready-future poller and scripted port doubles for [`super`] unit tests.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn,
};

use crate::port::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
    IOperatorEscalationPort, ReconcileIncidentFuture, ReconcileIncidentParams,
    ReconcileIncidentPayload, ReconcileIncidentReturn,
};

use super::interface::SharedOperatorEscalationPort;

pub(super) fn poll_ready_future<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory test future unexpectedly returned Poll::Pending"),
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
