//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mocks for [`super`].

use std::collections::BTreeMap;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};

use crate::declaration::{
    SubmissionIdentifier, SubmissionMemberDeclaration, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionReceiptConstructorParamsOverrides, build_submission_plan_parameters,
    build_submission_receipt,
};
use crate::port::{ISubmissionPort, SubmissionOutput, SubmissionPortFuture, SubmissionPortPayload};

use super::interface::{SubmissionCallDeps, SubmissionCallParams};
use super::interface_contract::{
    SubmissionConsumerContractDeps, SubmissionConsumerContractFuture,
    SubmissionConsumerContractParams, SubmissionConsumerContractPayload,
    SubmissionConsumerContractSuccessReturn, SubmissionConsumerRegressionCase,
    SubmissionContractCheckKind, SubmissionProducerContractDeps, SubmissionProducerContractFuture,
    SubmissionProducerContractParams, SubmissionProducerContractPayload,
    SubmissionProducerContractSuccessReturn, SubmissionProducerRegressionCase,
};

const DEFAULT_BASE_CHAIN_ID: u64 = 8_453;
const DEFAULT_PQ_CHAIN_ID: u64 = 512_001;
const DEFAULT_CONTRACT_CASES: u32 = 4;
const DEFAULT_CONTRACT_SEED: u64 = 0x5A5A_5A5A_5A5A_5A5A;

fn default_target_chain_ids() -> BTreeMap<Caip2ChainNamespace, Caip2ChainId> {
    BTreeMap::from([
        (
            Caip2ChainNamespace::Eip155,
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(DEFAULT_BASE_CHAIN_ID),
            }),
        ),
        (
            Caip2ChainNamespace::ChainPq,
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::ChainPq),
                chain_id: Some(DEFAULT_PQ_CHAIN_ID),
            }),
        ),
    ])
}

/// Fieldless overrides struct for [`build_submission_call_deps`] (`members` is handed as a leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionCallDepsOverrides;

/// Builds [`SubmissionCallDeps`] from handed `members` map and fieldless overrides.
#[must_use]
pub fn build_submission_call_deps<'a>(
    members: BTreeMap<SubmissionIdentifier, &'a dyn ISubmissionPort>,
    _overrides: SubmissionCallDepsOverrides,
) -> SubmissionCallDeps<'a> {
    SubmissionCallDeps { members }
}

/// Optional field overrides for [`build_submission_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionCallParamsOverrides {
    /// Optional replacement [`SubmissionIdentifier`].
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement [`SubmissionPlanParameters`].
    pub plan_params: Option<SubmissionPlanParameters>,
}

/// Builds valid [`SubmissionCallParams`] defaulting to `SelfFunded` `Base` `Terminal` `SubmitIntent`.
#[must_use]
pub fn build_submission_call_params(
    overrides: SubmissionCallParamsOverrides,
) -> SubmissionCallParams {
    SubmissionCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(SubmissionIdentifier::SelfFunded),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Fieldless overrides struct for [`build_submission_producer_contract_deps`] (`declaration` and `call_deps` are handed as leading parameters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionProducerContractDepsOverrides;

/// Builds [`SubmissionProducerContractDeps`] from handed `declaration` and `call_deps`.
#[must_use]
pub fn build_submission_producer_contract_deps<'a>(
    declaration: &'a SubmissionMemberDeclaration,
    call_deps: &'a SubmissionCallDeps<'a>,
    _overrides: SubmissionProducerContractDepsOverrides,
) -> SubmissionProducerContractDeps<'a> {
    SubmissionProducerContractDeps {
        declaration,
        call_deps,
    }
}

/// Optional field overrides for [`build_submission_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionProducerContractParamsOverrides {
    /// Optional replacement `proptest_cases` count (`1..=64`).
    pub proptest_cases: Option<u32>,
    /// Optional replacement deterministic `seed`.
    pub seed: Option<u64>,
}

/// Builds valid [`SubmissionProducerContractParams`].
#[must_use]
pub fn build_submission_producer_contract_params(
    overrides: SubmissionProducerContractParamsOverrides,
) -> SubmissionProducerContractParams {
    SubmissionProducerContractParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(DEFAULT_CONTRACT_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_submission_producer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionProducerRegressionCaseOverrides {
    /// Optional replacement [`SubmissionContractCheckKind`].
    pub check: Option<SubmissionContractCheckKind>,
    /// Optional replacement [`SubmissionPlanParameters`].
    pub plan_params: Option<SubmissionPlanParameters>,
    /// Optional replacement [`IntentActionKind`].
    pub intent_action: Option<IntentActionKind>,
    /// Optional replacement deterministic `sample_seed`.
    pub sample_seed: Option<u64>,
}

/// Builds a valid [`SubmissionProducerRegressionCase`] defaulting to `ValidSubmitFresh` with default `SelfFunded` `Base` plan parameters.
#[must_use]
pub fn build_submission_producer_regression_case(
    overrides: SubmissionProducerRegressionCaseOverrides,
) -> SubmissionProducerRegressionCase {
    SubmissionProducerRegressionCase {
        check: overrides
            .check
            .unwrap_or(SubmissionContractCheckKind::ValidSubmitFresh),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides::default(),
            )
        }),
        intent_action: overrides.intent_action.unwrap_or(IntentActionKind::Grant),
        sample_seed: overrides.sample_seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_submission_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionProducerContractPayloadOverrides {
    /// Optional replacement `target_chain_ids` map covering declared `CAIP-2` namespaces.
    pub target_chain_ids: Option<BTreeMap<Caip2ChainNamespace, Caip2ChainId>>,
    /// Optional replacement persisted `regression_cases`.
    pub regression_cases: Option<Vec<SubmissionProducerRegressionCase>>,
}

/// Builds valid [`SubmissionProducerContractPayload`] covering both `Eip155` (`8453`) and `ChainPq` (`512001`).
#[must_use]
pub fn build_submission_producer_contract_payload(
    overrides: SubmissionProducerContractPayloadOverrides,
) -> SubmissionProducerContractPayload {
    SubmissionProducerContractPayload {
        target_chain_ids: overrides
            .target_chain_ids
            .unwrap_or_else(default_target_chain_ids),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_submission_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionProducerContractSuccessReturnOverrides {
    /// Optional replacement `combinations_verified` tally.
    pub combinations_verified: Option<usize>,
    /// Optional replacement `samples_verified` tally.
    pub samples_verified: Option<usize>,
    /// Optional replacement `regressions_replayed` tally.
    pub regressions_replayed: Option<usize>,
}

/// Builds valid [`SubmissionProducerContractSuccessReturn`].
#[must_use]
pub fn build_submission_producer_contract_success_return(
    overrides: SubmissionProducerContractSuccessReturnOverrides,
) -> SubmissionProducerContractSuccessReturn {
    SubmissionProducerContractSuccessReturn {
        combinations_verified: overrides.combinations_verified.unwrap_or(1),
        samples_verified: overrides.samples_verified.unwrap_or(1),
        regressions_replayed: overrides.regressions_replayed.unwrap_or(0),
    }
}

/// Fieldless overrides struct for [`build_submission_consumer_contract_deps`] (`declaration` and `call_deps` are handed as leading parameters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionConsumerContractDepsOverrides;

/// Builds [`SubmissionConsumerContractDeps`] from handed `declaration` and `call_deps`.
#[must_use]
pub fn build_submission_consumer_contract_deps<'a>(
    declaration: &'a SubmissionMemberDeclaration,
    call_deps: &'a SubmissionCallDeps<'a>,
    _overrides: SubmissionConsumerContractDepsOverrides,
) -> SubmissionConsumerContractDeps<'a> {
    SubmissionConsumerContractDeps {
        declaration,
        call_deps,
    }
}

/// Optional field overrides for [`build_submission_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionConsumerContractParamsOverrides {
    /// Optional replacement `proptest_cases` count (`1..=64`).
    pub proptest_cases: Option<u32>,
    /// Optional replacement deterministic `seed`.
    pub seed: Option<u64>,
}

/// Builds valid [`SubmissionConsumerContractParams`].
#[must_use]
pub fn build_submission_consumer_contract_params(
    overrides: SubmissionConsumerContractParamsOverrides,
) -> SubmissionConsumerContractParams {
    SubmissionConsumerContractParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(DEFAULT_CONTRACT_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_submission_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionConsumerRegressionCaseOverrides {
    /// Optional replacement [`SubmissionContractCheckKind`].
    pub check: Option<SubmissionContractCheckKind>,
    /// Optional replacement [`SubmissionPlanParameters`].
    pub plan_params: Option<SubmissionPlanParameters>,
    /// Optional replacement [`IntentActionKind`].
    pub intent_action: Option<IntentActionKind>,
    /// Optional replacement `malformed_raw_bytes` (`Some(None)` clears it).
    pub malformed_raw_bytes: Option<Option<Vec<u8>>>,
    /// Optional replacement deterministic `sample_seed`.
    pub sample_seed: Option<u64>,
}

/// Builds a valid [`SubmissionConsumerRegressionCase`] defaulting to `AcceptedCombination` with default `SelfFunded` `Base` plan parameters.
#[must_use]
pub fn build_submission_consumer_regression_case(
    overrides: SubmissionConsumerRegressionCaseOverrides,
) -> SubmissionConsumerRegressionCase {
    SubmissionConsumerRegressionCase {
        check: overrides
            .check
            .unwrap_or(SubmissionContractCheckKind::AcceptedCombination),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides::default(),
            )
        }),
        intent_action: overrides.intent_action.unwrap_or(IntentActionKind::Grant),
        malformed_raw_bytes: overrides.malformed_raw_bytes.unwrap_or(None),
        sample_seed: overrides.sample_seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_submission_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionConsumerContractPayloadOverrides {
    /// Optional replacement `target_chain_ids` map covering declared `CAIP-2` namespaces.
    pub target_chain_ids: Option<BTreeMap<Caip2ChainNamespace, Caip2ChainId>>,
    /// Optional replacement persisted `regression_cases`.
    pub regression_cases: Option<Vec<SubmissionConsumerRegressionCase>>,
}

/// Builds valid [`SubmissionConsumerContractPayload`] covering both `Eip155` (`8453`) and `ChainPq` (`512001`).
#[must_use]
pub fn build_submission_consumer_contract_payload(
    overrides: SubmissionConsumerContractPayloadOverrides,
) -> SubmissionConsumerContractPayload {
    SubmissionConsumerContractPayload {
        target_chain_ids: overrides
            .target_chain_ids
            .unwrap_or_else(default_target_chain_ids),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_submission_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionConsumerContractSuccessReturnOverrides {
    /// Optional replacement `accepted_combinations_verified` tally.
    pub accepted_combinations_verified: Option<usize>,
    /// Optional replacement `rejected_variant_cases_verified` tally.
    pub rejected_variant_cases_verified: Option<usize>,
    /// Optional replacement `boundary_cases_verified` tally.
    pub boundary_cases_verified: Option<usize>,
    /// Optional replacement `malformed_cases_verified` tally.
    pub malformed_cases_verified: Option<usize>,
    /// Optional replacement `regressions_replayed` tally.
    pub regressions_replayed: Option<usize>,
}

/// Builds valid [`SubmissionConsumerContractSuccessReturn`].
#[must_use]
pub fn build_submission_consumer_contract_success_return(
    overrides: SubmissionConsumerContractSuccessReturnOverrides,
) -> SubmissionConsumerContractSuccessReturn {
    SubmissionConsumerContractSuccessReturn {
        accepted_combinations_verified: overrides.accepted_combinations_verified.unwrap_or(1),
        rejected_variant_cases_verified: overrides.rejected_variant_cases_verified.unwrap_or(1),
        boundary_cases_verified: overrides.boundary_cases_verified.unwrap_or(1),
        malformed_cases_verified: overrides.malformed_cases_verified.unwrap_or(1),
        regressions_replayed: overrides.regressions_replayed.unwrap_or(0),
    }
}

/// Standalone function mock matching [`super::SubmissionCallFn`] returning a default `SubmissionOutput::Receipt`.
pub fn mock_call_submission<'a>(
    _deps: &SubmissionCallDeps<'a>,
    _params: SubmissionCallParams,
    _payload: SubmissionPortPayload,
) -> SubmissionPortFuture<'a> {
    Box::pin(async move {
        Ok(SubmissionOutput::Receipt(build_submission_receipt(
            SubmissionReceiptConstructorParamsOverrides::default(),
        )))
    })
}

/// Standalone function mock matching [`super::SubmissionProducerContractFn`] returning default verified tallies.
pub fn mock_run_submission_producer_contract<'a>(
    _deps: &SubmissionProducerContractDeps<'a>,
    _params: SubmissionProducerContractParams,
    _payload: SubmissionProducerContractPayload,
) -> SubmissionProducerContractFuture<'a> {
    Box::pin(async move {
        Ok(build_submission_producer_contract_success_return(
            SubmissionProducerContractSuccessReturnOverrides::default(),
        ))
    })
}

/// Standalone function mock matching [`super::SubmissionConsumerContractFn`] returning default verified tallies.
pub fn mock_run_submission_consumer_contract<'a>(
    _deps: &SubmissionConsumerContractDeps<'a>,
    _params: SubmissionConsumerContractParams,
    _payload: SubmissionConsumerContractPayload,
) -> SubmissionConsumerContractFuture<'a> {
    Box::pin(async move {
        Ok(build_submission_consumer_contract_success_return(
            SubmissionConsumerContractSuccessReturnOverrides::default(),
        ))
    })
}
