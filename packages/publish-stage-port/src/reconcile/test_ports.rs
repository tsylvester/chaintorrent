//! Minimal `block_on_future`, scripted `IPublishStagePort` stub, and wrong-output `IIdempotencyStorePort` stub for [`super`].

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::port::{
    ExpiredRecordsPurgedResponseOverrides, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreOutput, IdempotencyStorePayload, IdempotencyStorePortParams,
    build_expired_records_purged_response, build_lapsed_records_listed_response,
    build_saga_run_checkpointed_response, build_single_use_outputs_claimed_response,
    build_stage_lease_or_replay_response, build_stage_lease_renewed_response,
    build_stage_outcome_settled_response, build_stage_resumed_or_replay_response,
};
use idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute;

use crate::error::PublishStageError;
use crate::port::{
    IPublishStagePort, PublishInvocationEnvelope, PublishStageCallFuture, PublishStageOutput,
    PublishStagePayload, PublishStagePortParams, PublishStageSettlementObservation,
    PublishStageSettlementQueryFuture, PublishStageSettlementQueryPayload,
};

pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    for _ in 0..64_u8 {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(value) => return value,
            Poll::Pending => {}
        }
    }
    panic!("test future did not resolve within bounded polls");
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecordedInvokeCall {
    pub(super) params: PublishStagePortParams,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) is_resume_by_key: bool,
}

#[derive(Default)]
pub(super) struct ScriptedPortState {
    pub(super) observe_calls: Vec<(PublishStagePortParams, PublishStageSettlementQueryPayload)>,
    pub(super) invoke_calls: Vec<RecordedInvokeCall>,
    pub(super) observe_result: Option<Result<PublishStageSettlementObservation, PublishStageError>>,
    pub(super) invoke_result: Option<Result<PublishStageOutput, PublishStageError>>,
}

pub(super) struct ScriptedPublishPort {
    pub(super) state: Arc<Mutex<ScriptedPortState>>,
    pub(super) private_sentinel: &'static str,
}

impl ScriptedPublishPort {
    pub(super) fn new(
        observe_result: Option<Result<PublishStageSettlementObservation, PublishStageError>>,
        invoke_result: Option<Result<PublishStageOutput, PublishStageError>>,
    ) -> (Self, Arc<Mutex<ScriptedPortState>>) {
        let state = Arc::new(Mutex::new(ScriptedPortState {
            observe_calls: Vec::new(),
            invoke_calls: Vec::new(),
            observe_result,
            invoke_result,
        }));
        (
            Self {
                state: Arc::clone(&state),
                private_sentinel: "PORT_PRIVATE_SENTINEL_9A8B",
            },
            state,
        )
    }
}

impl IPublishStagePort for ScriptedPublishPort {
    fn invoke<'a>(
        &'a self,
        params: PublishStagePortParams,
        payload: PublishStagePayload,
    ) -> PublishStageCallFuture<'a> {
        let _ = self.private_sentinel;
        let is_resume_by_key = matches!(payload.envelope, PublishInvocationEnvelope::ResumeByKey);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.invoke_calls.push(RecordedInvokeCall {
            params,
            idempotency_key: payload.idempotency_key,
            fencing_token: payload.fencing_token,
            is_resume_by_key,
        });
        let outcome = guard
            .invoke_result
            .take()
            .expect("scripted invoke result must be configured when invoke is called");
        Box::pin(std::future::ready(outcome))
    }

    fn observe_settlement<'a>(
        &'a self,
        params: PublishStagePortParams,
        payload: PublishStageSettlementQueryPayload,
    ) -> PublishStageSettlementQueryFuture<'a> {
        let _ = self.private_sentinel;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.observe_calls.push((params, payload));
        let outcome = guard
            .observe_result
            .take()
            .expect("scripted observe_settlement result must be configured when called");
        Box::pin(std::future::ready(outcome))
    }
}

pub(super) struct WrongOutputStorePort {
    pub(super) delegate: IdempotencyStorePortSubstitute,
    pub(super) wrong_on_call_number: usize,
    pub(super) calls: AtomicUsize,
}

impl IIdempotencyStorePort for WrongOutputStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let call_index = self.calls.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        if call_index == self.wrong_on_call_number {
            let wrong = IdempotencyStoreOutput::ExpiredRecordsPurged(
                build_expired_records_purged_response(
                    ExpiredRecordsPurgedResponseOverrides::default(),
                ),
            );
            return Box::pin(std::future::ready(Ok(wrong)));
        }
        self.delegate.invoke(params, payload)
    }
}

pub(super) fn all_store_outputs() -> [(IdempotencyStoreOperationKind, IdempotencyStoreOutput); 8] {
    [
        (
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                build_stage_lease_or_replay_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                build_stage_resumed_or_replay_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
                build_stage_lease_renewed_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::SettleStageOutcome,
            IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
                build_stage_outcome_settled_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(
                build_single_use_outputs_claimed_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::CheckpointSagaRun,
            IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(
                build_saga_run_checkpointed_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::ListLapsedRecords,
            IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
                build_lapsed_records_listed_response(Default::default()),
            )),
        ),
        (
            IdempotencyStoreOperationKind::PurgeExpiredRecords,
            IdempotencyStoreOutput::ExpiredRecordsPurged(build_expired_records_purged_response(
                Default::default(),
            )),
        ),
    ]
}
