//! Reusable `test-support` builders for [`super`] family-call and contract-runner structs, plus re-exports of verified tarball fixture helpers and standalone function mocks.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{StageIdempotencyKey, build_stage_idempotency_key};

use crate::declaration::{
    CasIdentifier, CasMemberDeclaration, CasStagePlanParams, build_cas_member_declaration,
    build_cas_stage_plan_params,
};
use crate::port::{CasOperationInput, ICasPort, build_cas_commit_artifact_input};

use super::interface::{
    CasCallDeps, CasCallParams, CasConsumerContractDeps, CasConsumerContractParams,
    CasConsumerContractPayload, CasConsumerContractSuccessReturn, CasConsumerRegressionCase,
    CasConsumerRegressionExpectation, CasContractTicketSample, CasProducerContractDeps,
    CasProducerContractParams, CasProducerContractPayload, CasProducerContractSuccessReturn,
    CasProducerRegressionCase, CasRegisteredMember, CasVerifiedTarballFixture,
};

pub use super::mock_fixtures::{
    CasVerifiedTarballFixtureOverrides, build_cas_verified_tarball_fixture,
    build_cas_verified_tarball_fixture_corpus,
};
pub use super::mock_function::{
    mock_call_cas, mock_run_cas_consumer_contract, mock_run_cas_producer_contract,
};

const DEFAULT_CONTRACT_SEEDED_CASES: u32 = 8;
const DEFAULT_PRODUCER_SEED: [u8; 32] = [0x41_u8; 32];
const DEFAULT_CONSUMER_SEED: [u8; 32] = [0x52_u8; 32];
const DEFAULT_CASES_VERIFIED: u64 = 1;

/// Optional field overrides for [`build_cas_registered_member`].
#[derive(Default)]
pub struct CasRegisteredMemberOverrides {
    /// Optional replacement [`CasMemberDeclaration`].
    pub declaration: Option<CasMemberDeclaration>,
}

/// Builds a valid [`CasRegisteredMember`] pairing the handed `port` with a cohesive [`CasMemberDeclaration`].
#[must_use]
pub fn build_cas_registered_member(
    port: Box<dyn ICasPort>,
    overrides: CasRegisteredMemberOverrides,
) -> CasRegisteredMember {
    CasRegisteredMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_cas_member_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_cas_call_deps`].
#[derive(Default)]
pub struct CasCallDepsOverrides {
    /// Optional replacement member registry map.
    pub members: Option<BTreeMap<CasIdentifier, CasRegisteredMember>>,
}

/// Builds a valid [`CasCallDeps`] defaulting `members` to an empty [`BTreeMap`].
#[must_use]
pub fn build_cas_call_deps(overrides: CasCallDepsOverrides) -> CasCallDeps {
    CasCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cas_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasCallParamsOverrides {
    /// Optional replacement [`CasIdentifier`].
    pub identifier: Option<CasIdentifier>,
    /// Optional replacement [`CasStagePlanParams`].
    pub plan_params: Option<CasStagePlanParams>,
}

/// Builds a valid [`CasCallParams`] defaulting to `Filesystem` and default `CommitArtifact` plan params.
#[must_use]
pub fn build_cas_call_params(overrides: CasCallParamsOverrides) -> CasCallParams {
    CasCallParams {
        identifier: overrides.identifier.unwrap_or(CasIdentifier::Filesystem),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_cas_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_producer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasProducerRegressionCaseOverrides {
    /// Optional replacement [`CasStagePlanParams`].
    pub plan_params: Option<CasStagePlanParams>,
    /// Optional replacement [`CasOperationInput`].
    pub operation_input: Option<CasOperationInput>,
    /// Optional replacement [`CasContractTicketSample`].
    pub ticket_sample: Option<CasContractTicketSample>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`CasProducerRegressionCase`].
#[must_use]
pub fn build_cas_producer_regression_case(
    overrides: CasProducerRegressionCaseOverrides,
) -> CasProducerRegressionCase {
    CasProducerRegressionCase {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_cas_stage_plan_params(Default::default())),
        operation_input: overrides.operation_input.unwrap_or_else(|| {
            CasOperationInput::CommitArtifact(build_cas_commit_artifact_input(Default::default()))
        }),
        ticket_sample: overrides
            .ticket_sample
            .unwrap_or(CasContractTicketSample::Absent),
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_producer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasProducerContractDepsOverrides {}

/// Builds a valid [`CasProducerContractDeps`] taking the handed `call_deps` ahead of overrides.
#[must_use]
pub fn build_cas_producer_contract_deps<'a>(
    call_deps: &'a CasCallDeps,
    _overrides: CasProducerContractDepsOverrides,
) -> CasProducerContractDeps<'a> {
    CasProducerContractDeps { call_deps }
}

/// Optional field overrides for [`build_cas_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasProducerContractParamsOverrides {
    /// Optional replacement target [`CasIdentifier`].
    pub identifier: Option<CasIdentifier>,
    /// Optional replacement seeded `proptest` case count.
    pub seeded_cases: Option<u32>,
    /// Optional replacement `32`-byte `ChaCha` RNG seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds a valid [`CasProducerContractParams`].
#[must_use]
pub fn build_cas_producer_contract_params(
    overrides: CasProducerContractParamsOverrides,
) -> CasProducerContractParams {
    CasProducerContractParams {
        identifier: overrides.identifier.unwrap_or(CasIdentifier::Filesystem),
        seeded_cases: overrides
            .seeded_cases
            .unwrap_or(DEFAULT_CONTRACT_SEEDED_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_PRODUCER_SEED),
    }
}

/// Optional field overrides for [`build_cas_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasProducerContractPayloadOverrides {
    /// Optional replacement verified tarball fixture vector.
    pub verified_tarball_fixtures: Option<Vec<CasVerifiedTarballFixture>>,
    /// Optional replacement persisted producer regression cases.
    pub regression_cases: Option<Vec<CasProducerRegressionCase>>,
}

/// Builds a valid [`CasProducerContractPayload`] populated with [`build_cas_verified_tarball_fixture_corpus`].
#[must_use]
pub fn build_cas_producer_contract_payload(
    overrides: CasProducerContractPayloadOverrides,
) -> CasProducerContractPayload {
    CasProducerContractPayload {
        verified_tarball_fixtures: overrides
            .verified_tarball_fixtures
            .unwrap_or_else(build_cas_verified_tarball_fixture_corpus),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cas_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasProducerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<u64>,
}

/// Builds a valid [`CasProducerContractSuccessReturn`].
#[must_use]
pub fn build_cas_producer_contract_success_return(
    overrides: CasProducerContractSuccessReturnOverrides,
) -> CasProducerContractSuccessReturn {
    CasProducerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(DEFAULT_CASES_VERIFIED),
    }
}

/// Optional field overrides for [`build_cas_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasConsumerRegressionCaseOverrides {
    /// Optional replacement [`CasConsumerRegressionExpectation`].
    pub expectation: Option<CasConsumerRegressionExpectation>,
    /// Optional replacement [`CasStagePlanParams`].
    pub plan_params: Option<CasStagePlanParams>,
    /// Optional replacement [`CasOperationInput`].
    pub operation_input: Option<CasOperationInput>,
    /// Optional replacement [`CasContractTicketSample`].
    pub ticket_sample: Option<CasContractTicketSample>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`CasConsumerRegressionCase`].
#[must_use]
pub fn build_cas_consumer_regression_case(
    overrides: CasConsumerRegressionCaseOverrides,
) -> CasConsumerRegressionCase {
    CasConsumerRegressionCase {
        expectation: overrides
            .expectation
            .unwrap_or(CasConsumerRegressionExpectation::AcceptedSuccess),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_cas_stage_plan_params(Default::default())),
        operation_input: overrides.operation_input.unwrap_or_else(|| {
            CasOperationInput::CommitArtifact(build_cas_commit_artifact_input(Default::default()))
        }),
        ticket_sample: overrides
            .ticket_sample
            .unwrap_or(CasContractTicketSample::Absent),
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_consumer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasConsumerContractDepsOverrides {}

/// Builds a valid [`CasConsumerContractDeps`] taking the handed `call_deps` ahead of overrides.
#[must_use]
pub fn build_cas_consumer_contract_deps<'a>(
    call_deps: &'a CasCallDeps,
    _overrides: CasConsumerContractDepsOverrides,
) -> CasConsumerContractDeps<'a> {
    CasConsumerContractDeps { call_deps }
}

/// Optional field overrides for [`build_cas_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasConsumerContractParamsOverrides {
    /// Optional replacement target [`CasIdentifier`].
    pub identifier: Option<CasIdentifier>,
    /// Optional replacement seeded `proptest` case count.
    pub seeded_cases: Option<u32>,
    /// Optional replacement `32`-byte `ChaCha` RNG seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds a valid [`CasConsumerContractParams`].
#[must_use]
pub fn build_cas_consumer_contract_params(
    overrides: CasConsumerContractParamsOverrides,
) -> CasConsumerContractParams {
    CasConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(CasIdentifier::Filesystem),
        seeded_cases: overrides
            .seeded_cases
            .unwrap_or(DEFAULT_CONTRACT_SEEDED_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONSUMER_SEED),
    }
}

/// Optional field overrides for [`build_cas_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasConsumerContractPayloadOverrides {
    /// Optional replacement verified tarball fixture vector.
    pub verified_tarball_fixtures: Option<Vec<CasVerifiedTarballFixture>>,
    /// Optional replacement persisted consumer regression cases.
    pub regression_cases: Option<Vec<CasConsumerRegressionCase>>,
}

/// Builds a valid [`CasConsumerContractPayload`] populated with [`build_cas_verified_tarball_fixture_corpus`].
#[must_use]
pub fn build_cas_consumer_contract_payload(
    overrides: CasConsumerContractPayloadOverrides,
) -> CasConsumerContractPayload {
    CasConsumerContractPayload {
        verified_tarball_fixtures: overrides
            .verified_tarball_fixtures
            .unwrap_or_else(build_cas_verified_tarball_fixture_corpus),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cas_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasConsumerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<u64>,
}

/// Builds a valid [`CasConsumerContractSuccessReturn`].
#[must_use]
pub fn build_cas_consumer_contract_success_return(
    overrides: CasConsumerContractSuccessReturnOverrides,
) -> CasConsumerContractSuccessReturn {
    CasConsumerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(DEFAULT_CASES_VERIFIED),
    }
}
