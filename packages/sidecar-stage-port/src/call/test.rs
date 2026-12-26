//! Unit tests proving `Send + Sync + 'static` bounds and `CallSidecarStageFn` surface wiring for [`super`].

use super::call_sidecar_stage;
use super::interface::{
    CallSidecarStageFn, SidecarStageCallDeps, SidecarStageCallParams, SidecarStageCallPayload,
    SidecarStageInvocationEnvelope, SidecarStageRegisteredMember,
};
use super::interface_contract::{
    RunSidecarStageConsumerContractFn, RunSidecarStageProducerContractFn,
    SidecarStageConsumerContractError, SidecarStageProducerContractError,
};
use super::{run_sidecar_stage_consumer_contract, run_sidecar_stage_producer_contract};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CALL-DISPATCH-SUCCESS@v3
/// Contract: every exported family-call and contract-runner type satisfies Send + Sync + 'static and the three entrypoints match their named Fn aliases.
/// Arrange: function pointers bound to CallSidecarStageFn, RunSidecarStageProducerContractFn, and RunSidecarStageConsumerContractFn.
/// Act: evaluate Send + Sync + 'static bounds and fn pointer bindings.
/// Assert: all types satisfy Send + Sync + 'static and all three entrypoints coerce to their named Fn aliases.
#[test]
fn exported_call_and_contract_surface_satisfies_bounds_and_fn_aliases() {
    // Arrange
    let _call_fn: CallSidecarStageFn = call_sidecar_stage;
    let _prod_fn: RunSidecarStageProducerContractFn = run_sidecar_stage_producer_contract;
    let _cons_fn: RunSidecarStageConsumerContractFn = run_sidecar_stage_consumer_contract;

    // Act
    assert_send_sync_static::<SidecarStageRegisteredMember>();
    assert_send_sync_static::<SidecarStageCallDeps>();
    assert_send_sync_static::<SidecarStageCallParams>();
    assert_send_sync_static::<SidecarStageInvocationEnvelope>();
    assert_send_sync_static::<SidecarStageCallPayload>();
    assert_send_sync_static::<SidecarStageProducerContractError>();
    assert_send_sync_static::<SidecarStageConsumerContractError>();

    // Assert
    assert!(core::mem::size_of::<SidecarStageCallParams>() > 0);
} // exported_call_and_contract_surface_satisfies_bounds_and_fn_aliases
