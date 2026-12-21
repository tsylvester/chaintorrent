//! `#[cfg(any(test, feature = "test-support"))]` `Option`-override builders and standalone function mocks for producer and consumer contract test runners in [`super`].

use std::collections::BTreeSet;
use std::future::ready;

use crate::declaration::ChainOperation;
use crate::ledger_views::ChainIdentifier;

use super::interface::{ChainCallDeps, ChainEndpointOrdinal};
use super::interface_contract::{
    ChainCallRegressionFixture, ChainConsumerContractDeps, ChainConsumerContractFuture,
    ChainConsumerContractParams, ChainConsumerContractPayload, ChainConsumerContractSummary,
    ChainContractVerificationCategory, ChainProducerContractDeps, ChainProducerContractFuture,
    ChainProducerContractParams, ChainProducerContractPayload, ChainProducerContractSummary,
};
use super::mock::{
    ChainEndpointOrdinalConstructorParamsOverrides, DEFAULT_CONTRACT_SEED,
    DEFAULT_SEEDED_CASES_PER_OPERATION, build_chain_endpoint_ordinal,
    default_post_admission_operations,
};
use super::mock_samples::persisted_chain_call_regression_fixtures;

/// Optional field overrides for [`build_chain_call_regression_fixture`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainCallRegressionFixtureOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub identifier: Option<ChainIdentifier>,
    /// Optional replacement post-admission [`ChainOperation`].
    pub operation: Option<ChainOperation>,
    /// Optional replacement [`ChainContractVerificationCategory`].
    pub category: Option<ChainContractVerificationCategory>,
    /// Optional replacement deterministic `32`-byte replay seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds a valid [`ChainCallRegressionFixture`].
#[must_use]
pub fn build_chain_call_regression_fixture(
    overrides: ChainCallRegressionFixtureOverrides,
) -> ChainCallRegressionFixture {
    ChainCallRegressionFixture {
        identifier: overrides.identifier.unwrap_or(ChainIdentifier::Base),
        operation: overrides
            .operation
            .unwrap_or(ChainOperation::EvaluateAuthorization),
        category: overrides
            .category
            .unwrap_or(ChainContractVerificationCategory::AcceptedFormExecution),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Fieldless optional overrides struct for [`build_chain_producer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainProducerContractDepsOverrides;

/// Builds [`ChainProducerContractDeps`] taking handed `call_deps: ChainCallDeps` ahead of `overrides`.
#[must_use]
pub fn build_chain_producer_contract_deps(
    call_deps: ChainCallDeps,
    _overrides: ChainProducerContractDepsOverrides,
) -> ChainProducerContractDeps {
    ChainProducerContractDeps { call_deps }
}

/// Optional field overrides for [`build_chain_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainProducerContractParamsOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub identifier: Option<ChainIdentifier>,
    /// Optional replacement [`ChainEndpointOrdinal`].
    pub endpoint_ordinal: Option<ChainEndpointOrdinal>,
    /// Optional replacement post-admission operation set.
    pub covered_operations: Option<BTreeSet<ChainOperation>>,
    /// Optional replacement seeded case count per operation.
    pub seeded_cases_per_operation: Option<u16>,
    /// Optional replacement deterministic `32`-byte seed.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds valid [`ChainProducerContractParams`] covering all twelve post-admission operations.
#[must_use]
pub fn build_chain_producer_contract_params(
    overrides: ChainProducerContractParamsOverrides,
) -> ChainProducerContractParams {
    ChainProducerContractParams {
        identifier: overrides.identifier.unwrap_or(ChainIdentifier::Base),
        endpoint_ordinal: overrides.endpoint_ordinal.unwrap_or_else(|| {
            build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default())
        }),
        covered_operations: overrides
            .covered_operations
            .unwrap_or_else(default_post_admission_operations),
        seeded_cases_per_operation: overrides
            .seeded_cases_per_operation
            .unwrap_or(DEFAULT_SEEDED_CASES_PER_OPERATION),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_chain_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainProducerContractPayloadOverrides {
    /// Optional replacement regression fixture list.
    pub regression_fixtures: Option<Vec<ChainCallRegressionFixture>>,
}

/// Builds valid [`ChainProducerContractPayload`] carrying [`persisted_chain_call_regression_fixtures`].
#[must_use]
pub fn build_chain_producer_contract_payload(
    overrides: ChainProducerContractPayloadOverrides,
) -> ChainProducerContractPayload {
    ChainProducerContractPayload {
        regression_fixtures: overrides
            .regression_fixtures
            .unwrap_or_else(persisted_chain_call_regression_fixtures),
    }
}

/// Optional field overrides for [`build_chain_producer_contract_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainProducerContractSummaryOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub identifier: Option<ChainIdentifier>,
    /// Optional replacement verified operation count.
    pub operations_verified: Option<usize>,
    /// Optional replacement verified emitted output count.
    pub emitted_outputs_verified: Option<usize>,
}

/// Builds valid [`ChainProducerContractSummary`].
#[must_use]
pub fn build_chain_producer_contract_summary(
    overrides: ChainProducerContractSummaryOverrides,
) -> ChainProducerContractSummary {
    ChainProducerContractSummary {
        identifier: overrides.identifier.unwrap_or(ChainIdentifier::Base),
        operations_verified: overrides.operations_verified.unwrap_or(12),
        emitted_outputs_verified: overrides.emitted_outputs_verified.unwrap_or(48),
    }
}

/// Standalone function mock matching [`super::interface_contract::RunChainProducerContractFn`] with zero extra parameters or hidden call-recording state.
pub fn mock_run_chain_producer_contract<'a>(
    _deps: &'a ChainProducerContractDeps,
    params: ChainProducerContractParams,
    _payload: ChainProducerContractPayload,
) -> ChainProducerContractFuture<'a> {
    let operations_verified = params.covered_operations.len();
    let emitted_outputs_verified = operations_verified
        .checked_mul(usize::from(params.seeded_cases_per_operation))
        .unwrap_or(operations_verified);
    Box::pin(ready(Ok(build_chain_producer_contract_summary(
        ChainProducerContractSummaryOverrides {
            identifier: Some(params.identifier),
            operations_verified: Some(operations_verified),
            emitted_outputs_verified: Some(emitted_outputs_verified),
        },
    ))))
}

/// Fieldless optional overrides struct for [`build_chain_consumer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainConsumerContractDepsOverrides;

/// Builds [`ChainConsumerContractDeps`] taking handed `call_deps: ChainCallDeps` ahead of `overrides`.
#[must_use]
pub fn build_chain_consumer_contract_deps(
    call_deps: ChainCallDeps,
    _overrides: ChainConsumerContractDepsOverrides,
) -> ChainConsumerContractDeps {
    ChainConsumerContractDeps { call_deps }
}

/// Optional field overrides for [`build_chain_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainConsumerContractParamsOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub identifier: Option<ChainIdentifier>,
    /// Optional replacement [`ChainEndpointOrdinal`].
    pub endpoint_ordinal: Option<ChainEndpointOrdinal>,
    /// Optional replacement post-admission operation set.
    pub covered_operations: Option<BTreeSet<ChainOperation>>,
    /// Optional replacement seeded case count per operation.
    pub seeded_cases_per_operation: Option<u16>,
    /// Optional replacement deterministic `32`-byte seed.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds valid [`ChainConsumerContractParams`] covering all twelve post-admission operations.
#[must_use]
pub fn build_chain_consumer_contract_params(
    overrides: ChainConsumerContractParamsOverrides,
) -> ChainConsumerContractParams {
    ChainConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(ChainIdentifier::Base),
        endpoint_ordinal: overrides.endpoint_ordinal.unwrap_or_else(|| {
            build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default())
        }),
        covered_operations: overrides
            .covered_operations
            .unwrap_or_else(default_post_admission_operations),
        seeded_cases_per_operation: overrides
            .seeded_cases_per_operation
            .unwrap_or(DEFAULT_SEEDED_CASES_PER_OPERATION),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_chain_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainConsumerContractPayloadOverrides {
    /// Optional replacement regression fixture list.
    pub regression_fixtures: Option<Vec<ChainCallRegressionFixture>>,
}

/// Builds valid [`ChainConsumerContractPayload`] carrying [`persisted_chain_call_regression_fixtures`].
#[must_use]
pub fn build_chain_consumer_contract_payload(
    overrides: ChainConsumerContractPayloadOverrides,
) -> ChainConsumerContractPayload {
    ChainConsumerContractPayload {
        regression_fixtures: overrides
            .regression_fixtures
            .unwrap_or_else(persisted_chain_call_regression_fixtures),
    }
}

/// Optional field overrides for [`build_chain_consumer_contract_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainConsumerContractSummaryOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub identifier: Option<ChainIdentifier>,
    /// Optional replacement accepted case count.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement descriptor refusal count.
    pub descriptor_refusals_verified: Option<usize>,
    /// Optional replacement boundary pair count.
    pub boundary_pairs_verified: Option<usize>,
    /// Optional replacement malformed value refusal count.
    pub malformed_value_refusals_verified: Option<usize>,
}

/// Builds valid [`ChainConsumerContractSummary`].
#[must_use]
pub fn build_chain_consumer_contract_summary(
    overrides: ChainConsumerContractSummaryOverrides,
) -> ChainConsumerContractSummary {
    ChainConsumerContractSummary {
        identifier: overrides.identifier.unwrap_or(ChainIdentifier::Base),
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(12),
        descriptor_refusals_verified: overrides.descriptor_refusals_verified.unwrap_or(12),
        boundary_pairs_verified: overrides.boundary_pairs_verified.unwrap_or(12),
        malformed_value_refusals_verified: overrides
            .malformed_value_refusals_verified
            .unwrap_or(12),
    }
}

/// Standalone function mock matching [`super::interface_contract::RunChainConsumerContractFn`] with zero extra parameters or hidden call-recording state.
pub fn mock_run_chain_consumer_contract<'a>(
    _deps: &'a ChainConsumerContractDeps,
    params: ChainConsumerContractParams,
    _payload: ChainConsumerContractPayload,
) -> ChainConsumerContractFuture<'a> {
    let ops = params.covered_operations.len();
    let seeded = ops
        .checked_mul(usize::from(params.seeded_cases_per_operation))
        .unwrap_or(ops);
    Box::pin(ready(Ok(build_chain_consumer_contract_summary(
        ChainConsumerContractSummaryOverrides {
            identifier: Some(params.identifier),
            accepted_cases_verified: Some(seeded),
            descriptor_refusals_verified: Some(ops),
            boundary_pairs_verified: Some(ops),
            malformed_value_refusals_verified: Some(seeded),
        },
    ))))
}
