//! Deterministic in-memory `ICasPort` and `IIdempotencyStorePort` test harnesses and fixture helpers for [`super`].

#![allow(clippy::expect_used)]

use std::collections::VecDeque;
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn,
};

use crate::declaration::{CasIdentifier, CasOperationKind};
use crate::error::{
    CasDisposition, CasErrorCauseInput, CasErrorConstructorParamsOverrides, build_cas_error,
};
use crate::port::{
    CasCallFuture, CasCallPayload, CasCallReturn, CasInvocationEnvelopeKind, CasPortParams,
    ICasPort,
};

pub const TEST_BASE_UNIX_MILLIS: u64 = 1_700_000_000_000;
pub const TEST_LEASE_LAPSED_UNIX_MILLIS: u64 = 1_700_000_060_000;

/// Synchronously polls an immediately ready future without real-time waits or executors.
pub fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("test harness future must resolve synchronously"),
    }
}

/// Recorded metadata for one `ICasPort::invoke` call observed by [`ScriptedCasPort`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedCasInvoke {
    pub operation: CasOperationKind,
    pub idempotency_key: StageIdempotencyKey,
    pub recovery_fencing_token: Option<FencingToken>,
    pub envelope_kind: CasInvocationEnvelopeKind,
    pub had_single_use_ticket: bool,
}

/// Deterministic scripted `ICasPort` double recording call metadata and popping queued responses.
pub struct ScriptedCasPort {
    responses: Mutex<VecDeque<CasCallReturn>>,
    calls: Mutex<Vec<RecordedCasInvoke>>,
    private_marker: &'static str,
}

impl ScriptedCasPort {
    pub fn new(responses: Vec<CasCallReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses.into()),
            calls: Mutex::new(Vec::new()),
            private_marker: "CAS_ADAPTER_PRIVATE_SENTINEL_9D2A",
        })
    }

    pub fn calls(&self) -> Vec<RecordedCasInvoke> {
        self.calls
            .lock()
            .expect("scripted cas port calls lock not poisoned")
            .clone()
    }
}

impl ICasPort for ScriptedCasPort {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let _ = self.private_marker;
        let envelope_kind = payload.envelope.kind();
        let had_single_use_ticket = payload
            .envelope
            .as_fresh()
            .and_then(|input| input.single_use_ticket_form())
            .is_some();
        self.calls
            .lock()
            .expect("scripted cas port calls lock not poisoned")
            .push(RecordedCasInvoke {
                operation: params.plan_params.operation,
                idempotency_key: payload.idempotency_key,
                recovery_fencing_token: payload.recovery_fencing_token,
                envelope_kind,
                had_single_use_ticket,
            });
        let popped = self
            .responses
            .lock()
            .expect("scripted cas port responses lock not poisoned")
            .pop_front();
        let response = match popped {
            Some(res) => res,
            None => Err(build_cas_error(CasErrorConstructorParamsOverrides {
                disposition: Some(CasDisposition::PreEffectFailure),
                operation: Some(params.plan_params.operation),
                cause: Some(CasErrorCauseInput::Refusal {
                    member: Some(CasIdentifier::Filesystem),
                    detail: crate::error::CasRefusalDetail::SymlinkEntryRejected,
                }),
                unconsumed_single_use_ticket: Some(None),
            })),
        };
        Box::pin(ready(response))
    }
}

/// Deterministic scripted `IIdempotencyStorePort` double for testing corrupted or unexpected store responses.
pub struct ScriptedStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
}

impl ScriptedStorePort {
    pub fn new(responses: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses.into()),
        })
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        _payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let response = self
            .responses
            .lock()
            .expect("scripted store port lock not poisoned")
            .pop_front()
            .expect("scripted store port exhausted queued responses");
        Box::pin(ready(response))
    }
}
