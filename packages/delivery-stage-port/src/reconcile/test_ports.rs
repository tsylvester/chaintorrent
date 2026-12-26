//! Test-only scripted [`IDeliveryStagePort`] test doubles and dummy member errors for [`super`].

use std::collections::VecDeque;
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
