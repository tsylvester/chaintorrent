//! Shared `#[cfg(test)]` polling helper and minimal `IPublishStagePort` test doubles for [`super`].

use std::error::Error;
use std::fmt;
use std::future::{Future, ready};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use protocol_products::piece_geometry::{
    GroupIndexForm, GroupIndexProductOverrides, build_group_index_product,
};

use crate::declaration::PublishStageOperationKind;
use crate::error::{
    PostEffectMemberErrorParamsOverrides, PreEffectMemberErrorParamsOverrides, PublishStageError,
    build_post_effect_member_error_params, build_publish_stage_member_error,
};
use crate::port::{
    BootstrapDependencyClosureOutputOverrides, DerivePublisherKeysOutputOverrides,
    DerivedPieceGroupKeyMaterialOverrides, IPublishStagePort, PublishDeploymentOutputOverrides,
    PublishStageCallFuture, PublishStageOutput, PublishStagePayload, PublishStagePortParams,
    PublishStageSettlementObservation, PublishStageSettlementQueryFuture,
    PublishStageSettlementQueryPayload, SetDynamicPricingAndMintOutputOverrides,
    build_bootstrap_dependency_closure_output, build_derive_publisher_keys_output,
    build_derived_piece_group_key_material, build_publish_deployment_output,
    build_set_dynamic_pricing_and_mint_output,
};

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory unit test future must resolve immediately"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TestMemberSentinelError {
    pub(super) tag: &'static str,
}

impl fmt::Display for TestMemberSentinelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "test_member_sentinel:{}", self.tag)
    }
}

impl Error for TestMemberSentinelError {}

pub(super) struct AlignedSuccessPort {
    pub(super) invoke_count: AtomicUsize,
}

impl AlignedSuccessPort {
    pub(super) fn new() -> Self {
        Self {
            invoke_count: AtomicUsize::new(0),
        }
    }
}

impl IPublishStagePort for AlignedSuccessPort {
    fn invoke<'a>(
        &'a self,
        params: PublishStagePortParams,
        _payload: PublishStagePayload,
    ) -> PublishStageCallFuture<'a> {
        self.invoke_count.fetch_add(1, Ordering::SeqCst);
        let output = match params.plan_params.operation() {
            PublishStageOperationKind::DerivePublisherKeys => {
                PublishStageOutput::DerivePublisherKeys(Box::new(
                    build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides {
                        derived_group_keys: Some(vec![build_derived_piece_group_key_material(
                            DerivedPieceGroupKeyMaterialOverrides {
                                group_index: Some(build_group_index_product(
                                    GroupIndexProductOverrides {
                                        form: Some(GroupIndexForm::EvmAbi),
                                        view: None,
                                    },
                                )),
                                ..Default::default()
                            },
                        )]),
                        ..Default::default()
                    }),
                ))
            }
            PublishStageOperationKind::PublishDeployment => {
                PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
                    PublishDeploymentOutputOverrides::default(),
                )))
            }
            PublishStageOperationKind::BootstrapDependencyClosure => {
                PublishStageOutput::BootstrapDependencyClosure(Box::new(
                    build_bootstrap_dependency_closure_output(
                        BootstrapDependencyClosureOutputOverrides::default(),
                    ),
                ))
            }
            PublishStageOperationKind::SetDynamicPricingAndMint => {
                PublishStageOutput::SetDynamicPricingAndMint(Box::new(
                    build_set_dynamic_pricing_and_mint_output(
                        SetDynamicPricingAndMintOutputOverrides::default(),
                    ),
                ))
            }
        };
        Box::pin(ready(Ok(output)))
    }

    fn observe_settlement<'a>(
        &'a self,
        _params: PublishStagePortParams,
        _payload: PublishStageSettlementQueryPayload,
    ) -> PublishStageSettlementQueryFuture<'a> {
        Box::pin(ready(Ok(
            PublishStageSettlementObservation::NoEffectRecorded,
        )))
    }
}

pub(super) struct PanicOnInvokePort;

impl IPublishStagePort for PanicOnInvokePort {
    fn invoke<'a>(
        &'a self,
        _params: PublishStagePortParams,
        _payload: PublishStagePayload,
    ) -> PublishStageCallFuture<'a> {
        panic!("pre-dispatch refusal must never invoke IPublishStagePort::invoke");
    }

    fn observe_settlement<'a>(
        &'a self,
        _params: PublishStagePortParams,
        _payload: PublishStageSettlementQueryPayload,
    ) -> PublishStageSettlementQueryFuture<'a> {
        Box::pin(ready(Ok(
            PublishStageSettlementObservation::IndeterminateUnqueryable,
        )))
    }
}

pub(super) struct MemberSourceErrorPort {
    pub(super) tag: &'static str,
    pub(super) post_effect: bool,
}

impl IPublishStagePort for MemberSourceErrorPort {
    fn invoke<'a>(
        &'a self,
        params: PublishStagePortParams,
        payload: PublishStagePayload,
    ) -> PublishStageCallFuture<'a> {
        let source = Box::new(TestMemberSentinelError { tag: self.tag });
        let err = if self.post_effect {
            PublishStageError::from_post_effect_member_source(
                build_post_effect_member_error_params(
                    source,
                    PostEffectMemberErrorParamsOverrides {
                        operation: Some(params.plan_params.operation()),
                        ..Default::default()
                    },
                ),
            )
        } else {
            build_publish_stage_member_error(
                source,
                PreEffectMemberErrorParamsOverrides {
                    operation: Some(params.plan_params.operation()),
                    unconsumed_single_use_inputs: Some(payload.into_unconsumed_single_use_inputs()),
                    ..Default::default()
                },
            )
        };
        Box::pin(ready(Err(err)))
    }

    fn observe_settlement<'a>(
        &'a self,
        _params: PublishStagePortParams,
        _payload: PublishStageSettlementQueryPayload,
    ) -> PublishStageSettlementQueryFuture<'a> {
        Box::pin(ready(Ok(
            PublishStageSettlementObservation::IndeterminateUnqueryable,
        )))
    }
}
