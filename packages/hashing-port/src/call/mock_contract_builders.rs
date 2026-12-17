//! Reusable `test-support` builders and standalone function mocks for producer-contract and consumer-contract runner
//! structs in [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::merkle_commitment::MerkleCustodyChallengeProduct;

use crate::declaration::{
    HashingMemberDeclaration, HashingOperationKind, HashingStagePlanParams,
    build_hashing_member_declaration, build_hashing_stage_plan_params,
};
use crate::port::{HashingPortPayload, SharedHashingPort, build_hashing_port_payload};

use super::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
    HashingConsumerContractParams, HashingConsumerContractPayload,
    HashingConsumerContractRegressionCase, HashingConsumerContractReturn,
    HashingConsumerContractSuccessReturn, HashingConsumerRegressionExpectation,
    HashingProducerContractCheck, HashingProducerContractDeps, HashingProducerContractError,
    HashingProducerContractParams, HashingProducerContractPayload,
    HashingProducerContractRegressionCase, HashingProducerContractReturn,
    HashingProducerContractSuccessReturn,
};

const DEFAULT_PRODUCER_CONTRACT_SEED: [u8; 32] = [0x51_u8; 32];
const DEFAULT_CONSUMER_CONTRACT_SEED: [u8; 32] = [0x52_u8; 32];
const DEFAULT_GENERATED_CASES: u32 = 2;

/// Optional field overrides for [`build_hashing_producer_contract_deps`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingProducerContractDepsOverrides {
    /// Optional replacement [`HashingMemberDeclaration`].
    pub declaration: Option<HashingMemberDeclaration>,
}

/// Builds a valid [`HashingProducerContractDeps`] pairing handed `port` with [`build_hashing_member_declaration`].
#[must_use]
pub fn build_hashing_producer_contract_deps(
    port: SharedHashingPort,
    overrides: HashingProducerContractDepsOverrides,
) -> HashingProducerContractDeps {
    HashingProducerContractDeps {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_hashing_member_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_hashing_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingProducerContractParamsOverrides {
    /// Optional replacement `32`-byte ChaCha `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `generated_cases_per_operation`.
    pub generated_cases_per_operation: Option<u32>,
}

/// Builds a valid [`HashingProducerContractParams`] with documented defaults (`2` cases per operation).
#[must_use]
pub fn build_hashing_producer_contract_params(
    overrides: HashingProducerContractParamsOverrides,
) -> HashingProducerContractParams {
    HashingProducerContractParams {
        seed: overrides.seed.unwrap_or(DEFAULT_PRODUCER_CONTRACT_SEED),
        generated_cases_per_operation: overrides
            .generated_cases_per_operation
            .unwrap_or(DEFAULT_GENERATED_CASES),
    }
}

/// Optional field overrides for [`build_hashing_producer_contract_regression_case`].
#[derive(Debug, Default)]
pub struct HashingProducerContractRegressionCaseOverrides {
    /// Optional replacement [`HashingStagePlanParams`].
    pub plan_params: Option<HashingStagePlanParams>,
    /// Optional replacement move-only [`HashingPortPayload`].
    pub payload: Option<HashingPortPayload>,
    /// Optional replacement `Option<MerkleCustodyChallengeProduct>`.
    pub challenge_request_context: Option<Option<MerkleCustodyChallengeProduct>>,
}

/// Builds a valid [`HashingProducerContractRegressionCase`] with mutually compatible `CommitMerkle` defaults.
#[must_use]
pub fn build_hashing_producer_contract_regression_case(
    overrides: HashingProducerContractRegressionCaseOverrides,
) -> HashingProducerContractRegressionCase {
    HashingProducerContractRegressionCase {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_hashing_stage_plan_params(Default::default())),
        payload: overrides
            .payload
            .unwrap_or_else(|| build_hashing_port_payload(Default::default())),
        challenge_request_context: overrides.challenge_request_context.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_hashing_producer_contract_payload`].
#[derive(Debug, Default)]
pub struct HashingProducerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<HashingProducerContractRegressionCase>>,
}

/// Builds a valid [`HashingProducerContractPayload`] defaulting to an empty regression vector.
#[must_use]
pub fn build_hashing_producer_contract_payload(
    overrides: HashingProducerContractPayloadOverrides,
) -> HashingProducerContractPayload {
    HashingProducerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_hashing_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashingProducerContractSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`HashingProducerContractSuccessReturn`] defaulting `cases_verified` to `1`.
#[must_use]
pub fn build_hashing_producer_contract_success_return(
    overrides: HashingProducerContractSuccessReturnOverrides,
) -> HashingProducerContractSuccessReturn {
    HashingProducerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_hashing_producer_contract_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingProducerContractErrorOverrides {
    /// Optional replacement [`HashingProducerContractCheck`].
    pub failed_check: Option<HashingProducerContractCheck>,
    /// Optional replacement [`HashingOperationKind`].
    pub operation: Option<HashingOperationKind>,
    /// Optional replacement secret-free `detail`.
    pub detail: Option<String>,
}

/// Builds a valid [`HashingProducerContractError`] with documented secret-free defaults.
#[must_use]
pub fn build_hashing_producer_contract_error(
    overrides: HashingProducerContractErrorOverrides,
) -> HashingProducerContractError {
    HashingProducerContractError {
        failed_check: overrides
            .failed_check
            .unwrap_or(HashingProducerContractCheck::OutputDescriptorMatchesComputed),
        operation: overrides
            .operation
            .unwrap_or(HashingOperationKind::CommitMerkle),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("synthetic producer contract failure")),
    }
}

/// Production-typed standalone function mock implementing [`super::HashingProducerContractFn`].
pub fn mock_run_hashing_producer_contract(
    _deps: &HashingProducerContractDeps,
    _params: HashingProducerContractParams,
    _payload: HashingProducerContractPayload,
) -> HashingProducerContractReturn {
    Ok(build_hashing_producer_contract_success_return(
        Default::default(),
    ))
}

/// Optional field overrides for [`build_hashing_consumer_contract_deps`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingConsumerContractDepsOverrides {
    /// Optional replacement [`HashingMemberDeclaration`].
    pub declaration: Option<HashingMemberDeclaration>,
}

/// Builds a valid [`HashingConsumerContractDeps`] pairing handed `port` with [`build_hashing_member_declaration`].
#[must_use]
pub fn build_hashing_consumer_contract_deps(
    port: SharedHashingPort,
    overrides: HashingConsumerContractDepsOverrides,
) -> HashingConsumerContractDeps {
    HashingConsumerContractDeps {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_hashing_member_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_hashing_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingConsumerContractParamsOverrides {
    /// Optional replacement `32`-byte ChaCha `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `generated_cases_per_check`.
    pub generated_cases_per_check: Option<u32>,
}

/// Builds a valid [`HashingConsumerContractParams`] with documented defaults (`2` cases per check).
#[must_use]
pub fn build_hashing_consumer_contract_params(
    overrides: HashingConsumerContractParamsOverrides,
) -> HashingConsumerContractParams {
    HashingConsumerContractParams {
        seed: overrides.seed.unwrap_or(DEFAULT_CONSUMER_CONTRACT_SEED),
        generated_cases_per_check: overrides
            .generated_cases_per_check
            .unwrap_or(DEFAULT_GENERATED_CASES),
    }
}

/// Optional field overrides for [`build_hashing_consumer_contract_regression_case`].
#[derive(Debug, Default)]
pub struct HashingConsumerContractRegressionCaseOverrides {
    /// Optional replacement [`HashingConsumerRegressionExpectation`].
    pub expectation: Option<HashingConsumerRegressionExpectation>,
    /// Optional replacement [`HashingStagePlanParams`].
    pub plan_params: Option<HashingStagePlanParams>,
    /// Optional replacement move-only [`HashingPortPayload`].
    pub payload: Option<HashingPortPayload>,
    /// Optional replacement `expected_recovered_single_use_inputs`.
    pub expected_recovered_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`HashingConsumerContractRegressionCase`] defaulting to `Succeeds` on `CommitMerkle`.
#[must_use]
pub fn build_hashing_consumer_contract_regression_case(
    overrides: HashingConsumerContractRegressionCaseOverrides,
) -> HashingConsumerContractRegressionCase {
    HashingConsumerContractRegressionCase {
        expectation: overrides
            .expectation
            .unwrap_or(HashingConsumerRegressionExpectation::Succeeds),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_hashing_stage_plan_params(Default::default())),
        payload: overrides
            .payload
            .unwrap_or_else(|| build_hashing_port_payload(Default::default())),
        expected_recovered_single_use_inputs: overrides
            .expected_recovered_single_use_inputs
            .unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_hashing_consumer_contract_payload`].
#[derive(Debug, Default)]
pub struct HashingConsumerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<HashingConsumerContractRegressionCase>>,
}

/// Builds a valid [`HashingConsumerContractPayload`] defaulting to an empty regression vector.
#[must_use]
pub fn build_hashing_consumer_contract_payload(
    overrides: HashingConsumerContractPayloadOverrides,
) -> HashingConsumerContractPayload {
    HashingConsumerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_hashing_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashingConsumerContractSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`HashingConsumerContractSuccessReturn`] defaulting `cases_verified` to `1`.
#[must_use]
pub fn build_hashing_consumer_contract_success_return(
    overrides: HashingConsumerContractSuccessReturnOverrides,
) -> HashingConsumerContractSuccessReturn {
    HashingConsumerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_hashing_consumer_contract_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingConsumerContractErrorOverrides {
    /// Optional replacement [`HashingConsumerContractCheck`].
    pub failed_check: Option<HashingConsumerContractCheck>,
    /// Optional replacement [`HashingOperationKind`].
    pub operation: Option<HashingOperationKind>,
    /// Optional replacement secret-free `detail`.
    pub detail: Option<String>,
}

/// Builds a valid [`HashingConsumerContractError`] with documented secret-free defaults.
#[must_use]
pub fn build_hashing_consumer_contract_error(
    overrides: HashingConsumerContractErrorOverrides,
) -> HashingConsumerContractError {
    HashingConsumerContractError {
        failed_check: overrides
            .failed_check
            .unwrap_or(HashingConsumerContractCheck::AcceptedFormCombinationSucceeds),
        operation: overrides
            .operation
            .unwrap_or(HashingOperationKind::CommitMerkle),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("synthetic consumer contract failure")),
    }
}

/// Production-typed standalone function mock implementing [`super::HashingConsumerContractFn`].
pub fn mock_run_hashing_consumer_contract(
    _deps: &HashingConsumerContractDeps,
    _params: HashingConsumerContractParams,
    _payload: HashingConsumerContractPayload,
) -> HashingConsumerContractReturn {
    Ok(build_hashing_consumer_contract_success_return(
        Default::default(),
    ))
}
