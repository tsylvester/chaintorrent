//! Shared synchronous polling, lock-poisoning, and fault-injecting harness helpers for [`super`] unit tests.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use crate::declaration::{DiscoveryDeclaration, DiscoveryInvocationPayload};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};
use crate::port::{
    DiscoveryPortCallFuture, DiscoveryPortParams, DiscoveryPortReturn, IDiscoveryPort,
};

use super::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    ApplyDiscoveryPortContractScenarioReturn, ApplyDiscoveryPortContractScenarioSuccessReturn,
    DiscoveryPortContractFuture, DiscoveryPortContractReturn, DiscoveryPortContractScenario,
    DiscoveryPortSubstitute, IDiscoveryPortContractHarness,
};

pub(super) fn poll_port_future(mut fut: DiscoveryPortCallFuture<'_>) -> DiscoveryPortReturn {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..64_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            return outcome;
        }
    }
    panic!("DiscoveryPortCallFuture did not resolve within 64 synchronous poll passes");
}

pub(super) fn poll_port_contract_future(
    mut fut: DiscoveryPortContractFuture<'_>,
) -> DiscoveryPortContractReturn {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..512_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            return outcome;
        }
    }
    panic!("DiscoveryPortContractFuture did not resolve within 512 synchronous poll passes");
}

pub(super) fn poison_substitute_lock(substitute: &Arc<DiscoveryPortSubstitute>) {
    let cloned = Arc::clone(substitute);
    let handle = std::thread::spawn(move || {
        let _guard = cloned.state.lock().expect("unpoisoned mutex");
        panic!("intentional test panic to poison DiscoveryPortSubstitute mutex");
    });
    assert!(handle.join().is_err());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FaultyHarnessMode {
    RefuseAnnouncedSwarm,
    IgnoreOuterEdgeFault,
    FailFinalResetAfterAllFaults,
}

pub(super) struct FaultyContractHarness {
    pub(super) inner: Arc<DiscoveryPortSubstitute>,
    pub(super) mode: FaultyHarnessMode,
    pub(super) reset_calls: AtomicUsize,
}

impl IDiscoveryPortContractHarness for FaultyContractHarness {
    fn apply_scenario(
        &self,
        params: ApplyDiscoveryPortContractScenarioParams,
        payload: ApplyDiscoveryPortContractScenarioPayload,
    ) -> ApplyDiscoveryPortContractScenarioReturn {
        match self.mode {
            FaultyHarnessMode::RefuseAnnouncedSwarm => match &payload.scenario {
                DiscoveryPortContractScenario::AnnouncedSwarm { .. } => {
                    Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: false })
                }
                DiscoveryPortContractScenario::ResetAvailable
                | DiscoveryPortContractScenario::EmptySwarm { .. }
                | DiscoveryPortContractScenario::OuterEdgeFault(_) => {
                    self.inner.apply_scenario(params, payload)
                }
            },
            FaultyHarnessMode::IgnoreOuterEdgeFault => match &payload.scenario {
                DiscoveryPortContractScenario::OuterEdgeFault(_) => {
                    Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
                }
                DiscoveryPortContractScenario::ResetAvailable
                | DiscoveryPortContractScenario::EmptySwarm { .. }
                | DiscoveryPortContractScenario::AnnouncedSwarm { .. } => {
                    self.inner.apply_scenario(params, payload)
                }
            },
            FaultyHarnessMode::FailFinalResetAfterAllFaults => match &payload.scenario {
                DiscoveryPortContractScenario::ResetAvailable => {
                    let count = self.reset_calls.fetch_add(1, Ordering::SeqCst);
                    if count >= 1 {
                        Err(DiscoveryError::from_refusal_detail(
                            DiscoveryRefusalDetailErrorParams {
                                disposition: DiscoveryDisposition::ValueRefusal,
                                member: Some(params.declaration.identifier()),
                                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                                    identifier: params.declaration.identifier(),
                                },
                            },
                        ))
                    } else {
                        self.inner.apply_scenario(params, payload)
                    }
                }
                DiscoveryPortContractScenario::EmptySwarm { .. }
                | DiscoveryPortContractScenario::AnnouncedSwarm { .. }
                | DiscoveryPortContractScenario::OuterEdgeFault(_) => {
                    self.inner.apply_scenario(params, payload)
                }
            },
        }
    }
}

pub(super) struct AlwaysAcceptingConsumerBrokenPort {
    pub(super) inner: Arc<DiscoveryPortSubstitute>,
    pub(super) declaration: DiscoveryDeclaration,
}

impl IDiscoveryPort for AlwaysAcceptingConsumerBrokenPort {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        let member = self.declaration.identifier();
        if !params.plan_params.includes_source(member) {
            let output_form = crate::declaration::DiscoveryMemberOutputForm::from_member_policy(
                member,
                self.declaration.emission_policy(),
                protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
                params.plan_params.output_codec_kind(),
            );
            let empty_batch = crate::declaration::DiscoveryMemberCandidateBatch::empty(
                crate::declaration::EmptyDiscoveryMemberCandidateBatchParams { output_form },
            );
            return Box::pin(std::future::ready(Ok(empty_batch)));
        }
        self.inner.invoke(params, payload)
    }
}
