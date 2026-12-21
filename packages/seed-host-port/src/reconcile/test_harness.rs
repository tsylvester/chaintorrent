//! Shared test-local scripted ports, synchronous future poller, and deterministic `proptest` sample helper for [`super`].

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParamsOverrides,
    build_pre_custody_refusal_error_params,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::declaration::{SeedHostIdentifier, SeedHostInvocationEnvelope, SeedHostOperationKind};
use crate::error::{
    SeedHostError, SeedHostErrorParamsOverrides, SeedHostInfallibleCause,
    SeedHostPreEffectDisposition, SeedHostPreEffectRefusal, build_seed_host_error_params,
};
use crate::port::{
    ISeedHostPort, SeedHostLeaseContext, SeedHostPortFuture, SeedHostPortParams,
    SeedHostPortPayload, SeedHostPortReturn,
};

pub(super) const TEST_PRIVATE_SENTINEL: &str = "PRIVATE_ADAPTER_SECRET_SENTINEL_9918";

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => unreachable!("test futures resolve synchronously without real-time waits"),
    }
}

pub(super) fn deterministic_sample<S: Strategy>(
    strategy: S,
    seed: [u8; 32],
) -> Result<S::Value, Box<dyn std::error::Error>> {
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let tree = strategy
        .new_tree(&mut runner)
        .map_err(|reason| format!("failed to generate deterministic proptest sample: {reason}"))?;
    Ok(tree.current())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecordedSeedHostCall {
    pub(super) params: SeedHostPortParams,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) lease_context: Option<SeedHostLeaseContext>,
    pub(super) is_resume_by_key: bool,
}

pub(super) struct ScriptedSeedHostPort {
    private_sentinel: &'static str,
    member_id: SeedHostIdentifier,
    responses: Mutex<VecDeque<SeedHostPortReturn>>,
    calls: Mutex<Vec<RecordedSeedHostCall>>,
}

impl ScriptedSeedHostPort {
    pub(super) fn new(
        member_id: SeedHostIdentifier,
        responses: Vec<SeedHostPortReturn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            private_sentinel: TEST_PRIVATE_SENTINEL,
            member_id,
            responses: Mutex::new(VecDeque::from(responses)),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn recorded_calls(&self) -> Vec<RecordedSeedHostCall> {
        match self.calls.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

impl ISeedHostPort for ScriptedSeedHostPort {
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        let _ = self.private_sentinel;
        let record = RecordedSeedHostCall {
            params,
            idempotency_key: payload.idempotency_key,
            lease_context: payload.lease_context,
            is_resume_by_key: matches!(payload.envelope, SeedHostInvocationEnvelope::ResumeByKey),
        };
        match self.calls.lock() {
            Ok(mut guard) => guard.push(record),
            Err(poisoned) => poisoned.into_inner().push(record),
        }
        let next = match self.responses.lock() {
            Ok(mut guard) => guard.pop_front(),
            Err(poisoned) => poisoned.into_inner().pop_front(),
        };
        let outcome = next.unwrap_or_else(|| {
            Err(SeedHostError::new(build_seed_host_error_params(
                SeedHostErrorParamsOverrides {
                    operation: Some(Some(params.plan_params.operation())),
                    cause: Some(SeedHostInfallibleCause::PreEffectRefusal {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        member_id: Some(self.member_id),
                        refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
                            stage_key: payload.idempotency_key,
                        },
                        unconsumed_single_use_ticket: None,
                    }),
                },
            )))
        });
        Box::pin(std::future::ready(outcome))
    }
}

pub(super) struct ScriptedStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
    call_count: Mutex<usize>,
}

impl ScriptedStorePort {
    pub(super) fn new(responses: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            call_count: Mutex::new(0_usize),
        })
    }

    pub(super) fn call_count(&self) -> usize {
        match self.call_count.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        _payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        match self.call_count.lock() {
            Ok(mut guard) => *guard = guard.saturating_add(1_usize),
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                *guard = guard.saturating_add(1_usize);
            }
        }
        let next = match self.responses.lock() {
            Ok(mut guard) => guard.pop_front(),
            Err(poisoned) => poisoned.into_inner().pop_front(),
        };
        let outcome = next.unwrap_or_else(|| {
            Err(IdempotencyStoreError::from_pre_custody_refusal(
                build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
                    disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
                    operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                    member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                    refusal: Some(IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                        identifier: IdempotencyStoreIdentifier::Redb,
                    }),
                    unconsumed_single_use_slots: Some(Vec::new()),
                }),
            ))
        });
        Box::pin(std::future::ready(outcome))
    }
}

pub(super) fn all_operations_except(
    excluded: SeedHostOperationKind,
) -> BTreeSet<SeedHostOperationKind> {
    SeedHostOperationKind::ALL
        .into_iter()
        .filter(|op| *op != excluded)
        .collect()
}
