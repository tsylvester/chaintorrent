//! Reusable `test-support` owned-object builders and standalone function mocks for [`super`].

use std::future::ready;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier,
    EntropyOutputOverrides, EntropyPlanParams, EntropyPlanParamsOverrides,
    build_entropy_declaration, build_entropy_output, build_entropy_plan_params,
};
use crate::port::{EntropyCallFuture, EntropyPortPayload};

use super::interface::{
    EntropyCallDeps, EntropyCallParams, EntropyConsumerContractFuture,
    EntropyConsumerContractSuccessReturn, EntropyContractParams, EntropyContractPayload,
    EntropyMemberMap, EntropyProducerContractFuture, EntropyProducerContractSuccessReturn,
};

const DEFAULT_CONTRACT_SEED: u64 = 0x5EED_0000_0000_0001;
const DEFAULT_CONTRACT_INTERIOR_SAMPLE_COUNT: usize = 8;
const DEFAULT_VERIFIED_ACCEPTED_SAMPLE_COUNT: usize = 10;
const DEFAULT_VERIFIED_BOUNDARY_REFUSAL_COUNT: usize = 3;
const DEFAULT_VERIFIED_MALFORMED_REFUSAL_COUNT: usize = 13;

/// Fieldless overrides struct for [`build_entropy_call_deps`] (handed `members` taken as leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyCallDepsOverrides {}

/// Builds an [`EntropyCallDeps`] collaborator slot over handed `members` keyed by [`EntropyIdentifier`].
#[must_use]
pub fn build_entropy_call_deps(
    members: EntropyMemberMap,
    _overrides: EntropyCallDepsOverrides,
) -> EntropyCallDeps {
    EntropyCallDeps { members }
}

/// Optional field overrides for [`build_entropy_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyCallParamsOverrides {
    /// Optional replacement selected [`EntropyIdentifier`].
    pub identifier: Option<EntropyIdentifier>,
    /// Optional replacement admitted stage [`EntropyPlanParams`].
    pub plan_params: Option<EntropyPlanParams>,
}

/// Builds a valid [`EntropyCallParams`] defaulting to [`EntropyIdentifier::Os`] and `32`-byte [`EntropyPlanParams`].
#[must_use]
pub fn build_entropy_call_params(overrides: EntropyCallParamsOverrides) -> EntropyCallParams {
    EntropyCallParams {
        identifier: overrides.identifier.unwrap_or(EntropyIdentifier::Os),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_entropy_plan_params(EntropyPlanParamsOverrides::default())),
    }
}

/// Standalone function mock matching [`super::EntropyCallFn`] and resolving to built default [`crate::declaration::EntropyOutput`].
#[must_use]
pub fn mock_call_entropy<'a>(
    _deps: &'a EntropyCallDeps,
    _params: EntropyCallParams,
    _payload: EntropyPortPayload,
) -> EntropyCallFuture<'a> {
    Box::pin(ready(Ok(build_entropy_output(
        EntropyOutputOverrides::default(),
    ))))
}

/// Optional field overrides for [`build_entropy_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyContractParamsOverrides {
    /// Optional replacement member [`EntropyDeclaration`].
    pub declaration: Option<EntropyDeclaration>,
    /// Optional replacement deterministic sample `seed`.
    pub seed: Option<u64>,
    /// Optional replacement bounded `interior_sample_count`.
    pub interior_sample_count: Option<usize>,
}

/// Builds a valid [`EntropyContractParams`] defaulting to [`EntropyIdentifier::Os`] (`1..=4096`), deterministic seed `0x5EED_0000_0000_0001`, and `8` interior samples.
#[must_use]
pub fn build_entropy_contract_params(
    overrides: EntropyContractParamsOverrides,
) -> EntropyContractParams {
    EntropyContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default())
        }),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        interior_sample_count: overrides
            .interior_sample_count
            .unwrap_or(DEFAULT_CONTRACT_INTERIOR_SAMPLE_COUNT),
    }
}

/// Optional field overrides for [`build_entropy_contract_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyContractPayloadOverrides {
    /// Optional replacement per-run [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`EntropyContractPayload`] delegating default idempotency-key creation to [`build_stage_idempotency_key`].
#[must_use]
pub fn build_entropy_contract_payload(
    overrides: EntropyContractPayloadOverrides,
) -> EntropyContractPayload {
    EntropyContractPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_entropy_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyProducerContractSuccessReturnOverrides {
    /// Optional replacement count of verified draw-width samples.
    pub verified_sample_count: Option<usize>,
}

/// Builds a valid [`EntropyProducerContractSuccessReturn`] defaulting `verified_sample_count` to `10`.
#[must_use]
pub fn build_entropy_producer_contract_success_return(
    overrides: EntropyProducerContractSuccessReturnOverrides,
) -> EntropyProducerContractSuccessReturn {
    EntropyProducerContractSuccessReturn {
        verified_sample_count: overrides
            .verified_sample_count
            .unwrap_or(DEFAULT_VERIFIED_ACCEPTED_SAMPLE_COUNT),
    }
}

/// Standalone function mock matching [`super::EntropyProducerContractFn`] and resolving to built default [`EntropyProducerContractSuccessReturn`].
#[must_use]
pub fn mock_run_entropy_producer_contract<'a>(
    _deps: &'a EntropyCallDeps,
    _params: EntropyContractParams,
    _payload: EntropyContractPayload,
) -> EntropyProducerContractFuture<'a> {
    Box::pin(ready(Ok(build_entropy_producer_contract_success_return(
        EntropyProducerContractSuccessReturnOverrides::default(),
    ))))
}

/// Optional field overrides for [`build_entropy_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyConsumerContractSuccessReturnOverrides {
    /// Optional replacement count of verified accepted draw-width samples.
    pub verified_accepted_sample_count: Option<usize>,
    /// Optional replacement count of verified boundary and cross-slot receipt refusals.
    pub verified_boundary_refusal_count: Option<usize>,
    /// Optional replacement count of verified malformed request-encoding value refusals.
    pub verified_malformed_refusal_count: Option<usize>,
}

/// Builds a valid [`EntropyConsumerContractSuccessReturn`] defaulting counts to `(10, 3, 13)`.
#[must_use]
pub fn build_entropy_consumer_contract_success_return(
    overrides: EntropyConsumerContractSuccessReturnOverrides,
) -> EntropyConsumerContractSuccessReturn {
    EntropyConsumerContractSuccessReturn {
        verified_accepted_sample_count: overrides
            .verified_accepted_sample_count
            .unwrap_or(DEFAULT_VERIFIED_ACCEPTED_SAMPLE_COUNT),
        verified_boundary_refusal_count: overrides
            .verified_boundary_refusal_count
            .unwrap_or(DEFAULT_VERIFIED_BOUNDARY_REFUSAL_COUNT),
        verified_malformed_refusal_count: overrides
            .verified_malformed_refusal_count
            .unwrap_or(DEFAULT_VERIFIED_MALFORMED_REFUSAL_COUNT),
    }
}

/// Standalone function mock matching [`super::EntropyConsumerContractFn`] and resolving to built default [`EntropyConsumerContractSuccessReturn`].
#[must_use]
pub fn mock_run_entropy_consumer_contract<'a>(
    _deps: &'a EntropyCallDeps,
    _params: EntropyContractParams,
    _payload: EntropyContractPayload,
) -> EntropyConsumerContractFuture<'a> {
    Box::pin(ready(Ok(build_entropy_consumer_contract_success_return(
        EntropyConsumerContractSuccessReturnOverrides::default(),
    ))))
}
