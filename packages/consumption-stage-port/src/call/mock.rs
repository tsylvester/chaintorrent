//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and exact-signature function mocks for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;

use crate::declaration::{
    AttemptAuthorizationOutputOverrides, ConsumptionOperationKind, ConsumptionStageIdentifier,
    ConsumptionStageMemberDeclaration, ConsumptionStageOutput, ConsumptionStagePayload,
    ConsumptionStagePlanParams, ConsumptionStagePlanParamsConstructorParamsOverrides,
    build_attempt_authorization_output, build_consumption_stage_plan_params,
};
use crate::port::{ConsumptionStageCallFuture, IConsumptionStagePort};

use super::interface::{ConsumptionStageCallDeps, ConsumptionStageCallParams};
use super::interface_contract::{
    ConsumptionStageConsumerContractFuture, ConsumptionStageConsumerContractParams,
    ConsumptionStageConsumerContractPayload, ConsumptionStageContractDeps,
    ConsumptionStageProducerContractFuture, ConsumptionStageProducerContractParams,
    ConsumptionStageProducerContractPayload,
};

pub use super::mock_contract_builders::{
    ConsumptionStageConsumerBaselineUnwrapOverrides,
    ConsumptionStageConsumerContractParamsOverrides,
    ConsumptionStageConsumerContractPayloadOverrides,
    ConsumptionStageConsumerContractSuccessReturnOverrides, ConsumptionStageProducerCaseOverrides,
    ConsumptionStageProducerContractParamsOverrides,
    ConsumptionStageProducerContractPayloadOverrides,
    ConsumptionStageProducerContractSuccessReturnOverrides,
    build_consumption_stage_consumer_baseline_unwrap,
    build_consumption_stage_consumer_contract_params,
    build_consumption_stage_consumer_contract_payload,
    build_consumption_stage_consumer_contract_success_return,
    build_consumption_stage_producer_case, build_consumption_stage_producer_contract_params,
    build_consumption_stage_producer_contract_payload,
    build_consumption_stage_producer_contract_success_return,
};

/// Optional field overrides for [`build_consumption_stage_call_deps`].
#[derive(Default)]
pub struct ConsumptionStageCallDepsOverrides {
    /// Optional replacement registered [`IConsumptionStagePort`] collaborator map.
    pub members: Option<BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>>>,
}

/// Builds a [`ConsumptionStageCallDeps`] defaulting to an empty collaborator map.
#[must_use]
pub fn build_consumption_stage_call_deps(
    overrides: ConsumptionStageCallDepsOverrides,
) -> ConsumptionStageCallDeps {
    ConsumptionStageCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_consumption_stage_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConsumptionStageCallParamsOverrides {
    /// Optional replacement target [`ConsumptionStageIdentifier`].
    pub identifier: Option<ConsumptionStageIdentifier>,
    /// Optional replacement fold-admitted [`ConsumptionStagePlanParams`].
    pub plan_params: Option<ConsumptionStagePlanParams>,
}

/// Builds valid [`ConsumptionStageCallParams`] defaulting to [`ConsumptionStageIdentifier::ReadPath`] and [`build_consumption_stage_plan_params`].
#[must_use]
pub fn build_consumption_stage_call_params(
    overrides: ConsumptionStageCallParamsOverrides,
) -> ConsumptionStageCallParams {
    ConsumptionStageCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(ConsumptionStageIdentifier::ReadPath),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_consumption_stage_contract_deps`] (all fields of [`ConsumptionStageContractDeps`] are handed borrows omitted from overrides).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConsumptionStageContractDepsOverrides {}

/// Builds a [`ConsumptionStageContractDeps`] taking handed `call_deps` and `declaration` references ahead of `overrides`.
#[must_use]
pub fn build_consumption_stage_contract_deps<'a>(
    call_deps: &'a ConsumptionStageCallDeps,
    declaration: &'a ConsumptionStageMemberDeclaration,
    _overrides: ConsumptionStageContractDepsOverrides,
) -> ConsumptionStageContractDeps<'a> {
    ConsumptionStageContractDeps {
        call_deps,
        declaration,
    }
}

/// Exact-signature function mock matching [`super::ConsumptionStageCallFn`] with zero extra parameters and zero configuration bags.
pub fn mock_call_consumption_stage<'a>(
    _deps: &'a ConsumptionStageCallDeps,
    _params: ConsumptionStageCallParams,
    _payload: ConsumptionStagePayload,
) -> ConsumptionStageCallFuture<'a> {
    let output = ConsumptionStageOutput::AttemptAuthorization(build_attempt_authorization_output(
        AttemptAuthorizationOutputOverrides::default(),
    ));
    Box::pin(ready(Ok(output)))
}

/// Exact-signature function mock matching [`super::ConsumptionStageProducerContractFn`] with zero extra parameters and zero configuration bags.
pub fn mock_run_consumption_stage_producer_contract<'a>(
    _deps: &'a ConsumptionStageContractDeps<'a>,
    _params: ConsumptionStageProducerContractParams,
    _payload: ConsumptionStageProducerContractPayload,
) -> ConsumptionStageProducerContractFuture<'a> {
    let verified_operations: BTreeSet<ConsumptionOperationKind> =
        ConsumptionOperationKind::ALL.into_iter().collect();
    let result = build_consumption_stage_producer_contract_success_return(
        ConsumptionStageProducerContractSuccessReturnOverrides {
            cases_verified: Some(verified_operations.len()),
            verified_operations: Some(verified_operations),
        },
    );
    Box::pin(ready(Ok(result)))
}

/// Exact-signature function mock matching [`super::ConsumptionStageConsumerContractFn`] with zero extra parameters and zero configuration bags.
pub fn mock_run_consumption_stage_consumer_contract<'a>(
    _deps: &'a ConsumptionStageContractDeps<'a>,
    _params: ConsumptionStageConsumerContractParams,
    _payload: ConsumptionStageConsumerContractPayload,
) -> ConsumptionStageConsumerContractFuture<'a> {
    let result = build_consumption_stage_consumer_contract_success_return(
        ConsumptionStageConsumerContractSuccessReturnOverrides::default(),
    );
    Box::pin(ready(Ok(result)))
}
