//! Standalone `test-support` function mocks implementing [`CasCallFn`], [`CasProducerContractFn`], and [`CasConsumerContractFn`] with identical signatures and zero extra parameters.

use crate::declaration::CasOperationKind;
use crate::port::{
    CasCallFuture, CasCallPayload, CasOutput, build_cas_commit_artifact_output,
    build_cas_compensate_commit_output, build_cas_enforce_quota_eviction_output,
    build_cas_finalize_commit_output, build_cas_inspect_cache_policy_output,
    build_cas_pin_project_output, build_cas_serve_hit_output, build_cas_unpin_project_output,
};

use super::interface::{
    CasCallDeps, CasCallFn, CasCallParams, CasConsumerContractDeps, CasConsumerContractFn,
    CasConsumerContractParams, CasConsumerContractPayload, CasConsumerContractReturn,
    CasProducerContractDeps, CasProducerContractFn, CasProducerContractParams,
    CasProducerContractPayload, CasProducerContractReturn,
};
use super::mock::{
    build_cas_consumer_contract_success_return, build_cas_producer_contract_success_return,
};

/// Standalone function mock implementing [`CasCallFn`] by dispatching exhaustively across all eight [`CasOperationKind`] variants to return a ready `Send` future resolving to `Ok(CasOutput)`.
#[must_use]
pub fn mock_call_cas<'a>(
    _deps: &'a CasCallDeps,
    params: CasCallParams,
    _payload: CasCallPayload,
) -> CasCallFuture<'a> {
    let output = match params.plan_params.operation {
        CasOperationKind::CommitArtifact => {
            CasOutput::CommitArtifact(build_cas_commit_artifact_output(Default::default()))
        }
        CasOperationKind::FinalizeCommit => {
            CasOutput::FinalizeCommit(build_cas_finalize_commit_output(Default::default()))
        }
        CasOperationKind::CompensateCommit => {
            CasOutput::CompensateCommit(build_cas_compensate_commit_output(Default::default()))
        }
        CasOperationKind::ServeHit => {
            CasOutput::ServeHit(build_cas_serve_hit_output(Default::default()))
        }
        CasOperationKind::PinProject => {
            CasOutput::PinProject(build_cas_pin_project_output(Default::default()))
        }
        CasOperationKind::UnpinProject => {
            CasOutput::UnpinProject(build_cas_unpin_project_output(Default::default()))
        }
        CasOperationKind::EnforceQuotaEviction => CasOutput::EnforceQuotaEviction(
            build_cas_enforce_quota_eviction_output(Default::default()),
        ),
        CasOperationKind::InspectCachePolicy => {
            CasOutput::InspectCachePolicy(build_cas_inspect_cache_policy_output(Default::default()))
        }
    };
    Box::pin(async move { Ok(output) })
}

/// Standalone function mock implementing [`CasProducerContractFn`] with identical signature and zero extra parameters.
pub fn mock_run_cas_producer_contract(
    _deps: &CasProducerContractDeps<'_>,
    _params: CasProducerContractParams,
    _payload: CasProducerContractPayload,
) -> CasProducerContractReturn {
    Ok(build_cas_producer_contract_success_return(
        Default::default(),
    ))
}

/// Standalone function mock implementing [`CasConsumerContractFn`] with identical signature and zero extra parameters.
pub fn mock_run_cas_consumer_contract(
    _deps: &CasConsumerContractDeps<'_>,
    _params: CasConsumerContractParams,
    _payload: CasConsumerContractPayload,
) -> CasConsumerContractReturn {
    Ok(build_cas_consumer_contract_success_return(
        Default::default(),
    ))
}

const _: CasCallFn = mock_call_cas;
const _: CasProducerContractFn = mock_run_cas_producer_contract;
const _: CasConsumerContractFn = mock_run_cas_consumer_contract;
