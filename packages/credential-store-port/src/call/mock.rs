//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and standalone production-typed function mocks for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, build_execution_stage_idempotency_key,
};

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreStagePlanParams,
    build_credential_store_declaration, build_credential_store_stage_plan_params,
};
use crate::port::{
    CredentialStoreCallFuture, CredentialStoreInvocationEnvelope, build_credential_store_input,
    build_credential_store_output,
};

use super::interface::{
    CredentialStoreCallDeps, CredentialStoreCallParams, CredentialStoreCallPayload,
    CredentialStoreMemberMap,
};
use super::interface_contract::{
    CONTRACT_RUNNER_SEED_BYTE_LENGTH, CredentialStoreConsumerContractFuture,
    CredentialStoreConsumerContractParams, CredentialStoreConsumerContractPayload,
    CredentialStoreConsumerContractSuccessReturn, CredentialStoreProducerContractFuture,
    CredentialStoreProducerContractParams, CredentialStoreProducerContractPayload,
    CredentialStoreProducerContractSuccessReturn, PreSeededActiveSlotsMap,
};

const DEFAULT_CONTRACT_SAMPLE_COUNT: u32 = 2;
const DEFAULT_CONTRACT_CASES_VERIFIED: u32 = 1;
const DEFAULT_CONTRACT_SEED_FILL_BYTE: u8 = 0xA5;

/// Empty braced overrides struct for [`build_credential_store_call_deps`] omitting the handed [`CredentialStoreMemberMap`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreCallDepsOverrides {}

/// Builds a valid [`CredentialStoreCallDeps`] around the caller-handed `members` map without duplicating the stateful port substitute owned by `port_substitute`.
#[must_use]
pub fn build_credential_store_call_deps(
    members: CredentialStoreMemberMap,
    overrides: CredentialStoreCallDepsOverrides,
) -> CredentialStoreCallDeps {
    let CredentialStoreCallDepsOverrides {} = overrides;
    CredentialStoreCallDeps { members }
}

/// Optional field overrides for [`build_credential_store_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreCallParamsOverrides {
    /// Optional replacement operating-system native keystore member identifier.
    pub identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement validated stage operation plan parameters.
    pub plan_params: Option<CredentialStoreStagePlanParams>,
}

/// Builds a valid [`CredentialStoreCallParams`] defaulting to `MacosKeychain` and [`build_credential_store_stage_plan_params`].
#[must_use]
pub fn build_credential_store_call_params(
    overrides: CredentialStoreCallParamsOverrides,
) -> CredentialStoreCallParams {
    CredentialStoreCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_credential_store_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_credential_store_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CredentialStoreCallPayloadOverrides {
    /// Optional replacement narrowed non-`SagaRun` execution stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement fresh or key-only resume invocation envelope.
    pub envelope: Option<CredentialStoreInvocationEnvelope>,
}

/// Builds a valid move-only [`CredentialStoreCallPayload`] defaulting to [`build_execution_stage_idempotency_key`] and `Fresh(build_credential_store_input(...))`.
#[must_use]
pub fn build_credential_store_call_payload(
    overrides: CredentialStoreCallPayloadOverrides,
) -> CredentialStoreCallPayload {
    CredentialStoreCallPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        envelope: overrides.envelope.unwrap_or_else(|| {
            CredentialStoreInvocationEnvelope::Fresh(build_credential_store_input(
                Default::default(),
            ))
        }),
    }
}

/// Production-typed standalone function mock conforming to [`super::CredentialStoreCallFn`].
pub fn mock_call_credential_store<'a>(
    _deps: &'a CredentialStoreCallDeps,
    _params: CredentialStoreCallParams,
    _payload: CredentialStoreCallPayload,
) -> CredentialStoreCallFuture<'a> {
    Box::pin(std::future::ready(Ok(build_credential_store_output(
        Default::default(),
    ))))
}

/// Optional field overrides for [`build_credential_store_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreProducerContractParamsOverrides {
    /// Optional replacement member declaration.
    pub declaration: Option<CredentialStoreDeclaration>,
    /// Optional replacement deterministic sample count per form.
    pub sample_count_per_form: Option<u32>,
}

/// Builds valid [`CredentialStoreProducerContractParams`].
#[must_use]
pub fn build_credential_store_producer_contract_params(
    overrides: CredentialStoreProducerContractParamsOverrides,
) -> CredentialStoreProducerContractParams {
    CredentialStoreProducerContractParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_credential_store_declaration(Default::default())),
        sample_count_per_form: overrides
            .sample_count_per_form
            .unwrap_or(DEFAULT_CONTRACT_SAMPLE_COUNT),
    }
}

/// Optional field overrides for [`build_credential_store_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreProducerContractPayloadOverrides {
    /// Optional replacement `256`-bit `ChaCha` deterministic `proptest` RNG seed.
    pub deterministic_seed: Option<[u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH]>,
    /// Optional replacement pre-seeded active slots map for read-only load declarations.
    pub pre_seeded_active_slots: Option<PreSeededActiveSlotsMap>,
}

/// Builds valid [`CredentialStoreProducerContractPayload`].
#[must_use]
pub fn build_credential_store_producer_contract_payload(
    overrides: CredentialStoreProducerContractPayloadOverrides,
) -> CredentialStoreProducerContractPayload {
    CredentialStoreProducerContractPayload {
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or([DEFAULT_CONTRACT_SEED_FILL_BYTE; CONTRACT_RUNNER_SEED_BYTE_LENGTH]),
        pre_seeded_active_slots: overrides.pre_seeded_active_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_credential_store_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreProducerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<u32>,
}

/// Builds valid [`CredentialStoreProducerContractSuccessReturn`].
#[must_use]
pub fn build_credential_store_producer_contract_success_return(
    overrides: CredentialStoreProducerContractSuccessReturnOverrides,
) -> CredentialStoreProducerContractSuccessReturn {
    CredentialStoreProducerContractSuccessReturn {
        cases_verified: overrides
            .cases_verified
            .unwrap_or(DEFAULT_CONTRACT_CASES_VERIFIED),
    }
}

/// Production-typed standalone function mock conforming to [`super::CredentialStoreProducerContractFn`].
pub fn mock_run_credential_store_producer_contract<'a>(
    _deps: &'a CredentialStoreCallDeps,
    _params: CredentialStoreProducerContractParams,
    _payload: CredentialStoreProducerContractPayload,
) -> CredentialStoreProducerContractFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_credential_store_producer_contract_success_return(Default::default()),
    )))
}

/// Optional field overrides for [`build_credential_store_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreConsumerContractParamsOverrides {
    /// Optional replacement member declaration.
    pub declaration: Option<CredentialStoreDeclaration>,
    /// Optional replacement deterministic sample count per form.
    pub sample_count_per_form: Option<u32>,
}

/// Builds valid [`CredentialStoreConsumerContractParams`].
#[must_use]
pub fn build_credential_store_consumer_contract_params(
    overrides: CredentialStoreConsumerContractParamsOverrides,
) -> CredentialStoreConsumerContractParams {
    CredentialStoreConsumerContractParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_credential_store_declaration(Default::default())),
        sample_count_per_form: overrides
            .sample_count_per_form
            .unwrap_or(DEFAULT_CONTRACT_SAMPLE_COUNT),
    }
}

/// Optional field overrides for [`build_credential_store_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreConsumerContractPayloadOverrides {
    /// Optional replacement `256`-bit `ChaCha` deterministic `proptest` RNG seed.
    pub deterministic_seed: Option<[u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH]>,
    /// Optional replacement pre-seeded active slots map for read-only load declarations.
    pub pre_seeded_active_slots: Option<PreSeededActiveSlotsMap>,
}

/// Builds valid [`CredentialStoreConsumerContractPayload`].
#[must_use]
pub fn build_credential_store_consumer_contract_payload(
    overrides: CredentialStoreConsumerContractPayloadOverrides,
) -> CredentialStoreConsumerContractPayload {
    CredentialStoreConsumerContractPayload {
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or([DEFAULT_CONTRACT_SEED_FILL_BYTE; CONTRACT_RUNNER_SEED_BYTE_LENGTH]),
        pre_seeded_active_slots: overrides.pre_seeded_active_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_credential_store_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreConsumerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<u32>,
}

/// Builds valid [`CredentialStoreConsumerContractSuccessReturn`].
#[must_use]
pub fn build_credential_store_consumer_contract_success_return(
    overrides: CredentialStoreConsumerContractSuccessReturnOverrides,
) -> CredentialStoreConsumerContractSuccessReturn {
    CredentialStoreConsumerContractSuccessReturn {
        cases_verified: overrides
            .cases_verified
            .unwrap_or(DEFAULT_CONTRACT_CASES_VERIFIED),
    }
}

/// Production-typed standalone function mock conforming to [`super::CredentialStoreConsumerContractFn`].
pub fn mock_run_credential_store_consumer_contract<'a>(
    _deps: &'a CredentialStoreCallDeps,
    _params: CredentialStoreConsumerContractParams,
    _payload: CredentialStoreConsumerContractPayload,
) -> CredentialStoreConsumerContractFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_credential_store_consumer_contract_success_return(Default::default()),
    )))
}
