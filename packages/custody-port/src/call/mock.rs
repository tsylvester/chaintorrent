//! Reusable `test-support` `Option`-override builders for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    CustodyIdentifier, CustodyMemberDeclaration, CustodyMemberDeclarationOverrides,
    CustodyOperationKind, CustodyStagePlanParams, CustodyStagePlanParamsOverrides, DeviceRole,
    build_custody_member_declaration, build_custody_stage_plan_params,
};
use crate::error::{
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, ICustodyPort,
    ProvisionRootAuthorityRequestOverrides, build_provision_root_authority_request,
};

use super::interface::{CustodyCallDeps, CustodyCallMember, CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerContractDeps,
    CustodyConsumerContractParams, CustodyConsumerContractPayload,
    CustodyConsumerContractSuccessReturn, CustodyConsumerFailureSummary, CustodyConsumerSampleCase,
    CustodyProducerContractCheck, CustodyProducerContractDeps, CustodyProducerContractParams,
    CustodyProducerContractPayload, CustodyProducerContractSuccessReturn,
    CustodyProducerFailureSummary, CustodyProducerSampleCase,
    DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT,
};

pub use super::mock_functions::{
    mock_call_custody, mock_run_custody_consumer_contract, mock_run_custody_producer_contract,
};

/// Optional field overrides for [`build_custody_call_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyCallMemberOverrides {
    /// Optional replacement [`CustodyMemberDeclaration`].
    pub declaration: Option<CustodyMemberDeclaration>,
}

/// Builds a [`CustodyCallMember`] pairing the handed `port` with a valid [`CustodyMemberDeclaration`].
#[must_use]
pub fn build_custody_call_member(
    port: Arc<dyn ICustodyPort>,
    overrides: CustodyCallMemberOverrides,
) -> CustodyCallMember {
    CustodyCallMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_custody_member_declaration(CustodyMemberDeclarationOverrides::default())
        }),
        port,
    }
}

/// Optional field overrides for [`build_custody_call_deps`].
#[derive(Clone, Debug, Default)]
pub struct CustodyCallDepsOverrides {
    /// Optional replacement member registry map.
    pub members: Option<BTreeMap<CustodyIdentifier, CustodyCallMember>>,
}

/// Builds a [`CustodyCallDeps`] defaulting to an empty member registry so callers supply stateful ports explicitly.
#[must_use]
pub fn build_custody_call_deps(overrides: CustodyCallDepsOverrides) -> CustodyCallDeps {
    CustodyCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_custody_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyCallParamsOverrides {
    /// Optional replacement [`CustodyIdentifier`].
    pub identifier: Option<CustodyIdentifier>,
    /// Optional replacement [`CustodyStagePlanParams`].
    pub plan_params: Option<CustodyStagePlanParams>,
}

/// Builds a valid [`CustodyCallParams`] defaulting to `Keyring` `Root` `ProvisionRootAuthority` `V1`.
#[must_use]
pub fn build_custody_call_params(overrides: CustodyCallParamsOverrides) -> CustodyCallParams {
    CustodyCallParams {
        identifier: overrides.identifier.unwrap_or(CustodyIdentifier::Keyring),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_custody_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`CustodyInvocationEnvelope`].
    pub envelope: Option<CustodyInvocationEnvelope>,
}

/// Builds a valid [`CustodyCallPayload`] defaulting to a `Fresh` `ProvisionRootAuthority` request.
#[must_use]
pub fn build_custody_call_payload(overrides: CustodyCallPayloadOverrides) -> CustodyCallPayload {
    CustodyCallPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::ProvisionRootAuthority(
                Box::new(build_provision_root_authority_request(
                    ProvisionRootAuthorityRequestOverrides::default(),
                )),
            )))
        }),
    }
}

/// Optional field overrides for [`build_custody_producer_sample_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyProducerSampleCaseOverrides {
    /// Optional replacement case index.
    pub case_index: Option<u32>,
    /// Optional replacement [`CustodyCallParams`].
    pub params: Option<CustodyCallParams>,
    /// Optional replacement [`CustodyCallPayload`].
    pub payload: Option<CustodyCallPayload>,
}

/// Builds a valid [`CustodyProducerSampleCase`] defaulting to case index `0` and `ProvisionRootAuthority`.
#[must_use]
pub fn build_custody_producer_sample_case(
    overrides: CustodyProducerSampleCaseOverrides,
) -> CustodyProducerSampleCase {
    CustodyProducerSampleCase {
        case_index: overrides.case_index.unwrap_or(0_u32),
        params: overrides
            .params
            .unwrap_or_else(|| build_custody_call_params(CustodyCallParamsOverrides::default())),
        payload: overrides
            .payload
            .unwrap_or_else(|| build_custody_call_payload(CustodyCallPayloadOverrides::default())),
    }
}

/// Optional field overrides for [`build_custody_producer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct CustodyProducerContractDepsOverrides {
    /// Optional replacement [`CustodyCallDeps`].
    pub call_deps: Option<CustodyCallDeps>,
}

/// Builds a [`CustodyProducerContractDeps`] wrapping `call_deps` (or an empty [`CustodyCallDeps`] by default).
#[must_use]
pub fn build_custody_producer_contract_deps(
    overrides: CustodyProducerContractDepsOverrides,
) -> CustodyProducerContractDeps {
    CustodyProducerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_custody_call_deps(CustodyCallDepsOverrides::default())),
    }
}

/// Optional field overrides for [`build_custody_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyProducerContractParamsOverrides {
    /// Optional replacement [`CustodyIdentifier`].
    pub identifier: Option<CustodyIdentifier>,
    /// Optional replacement deterministic RNG seed.
    pub seed: Option<u64>,
    /// Optional replacement sample count.
    pub sample_count: Option<u32>,
}

/// Builds a valid [`CustodyProducerContractParams`] defaulting to `Keyring`, seed `1`, and [`DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT`].
#[must_use]
pub fn build_custody_producer_contract_params(
    overrides: CustodyProducerContractParamsOverrides,
) -> CustodyProducerContractParams {
    CustodyProducerContractParams {
        identifier: overrides.identifier.unwrap_or(CustodyIdentifier::Keyring),
        seed: overrides.seed.unwrap_or(1_u64),
        sample_count: overrides
            .sample_count
            .unwrap_or(DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT),
    }
}

/// Optional field overrides for [`build_custody_producer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyProducerContractPayloadOverrides {
    /// Optional replacement persisted regression cases.
    pub regression_cases: Option<Vec<CustodyProducerSampleCase>>,
    /// Optional replacement supplemental valid cases.
    pub supplemental_valid_cases: Option<Vec<CustodyProducerSampleCase>>,
}

/// Builds a [`CustodyProducerContractPayload`] defaulting to empty regression and supplemental case lists.
#[must_use]
pub fn build_custody_producer_contract_payload(
    overrides: CustodyProducerContractPayloadOverrides,
) -> CustodyProducerContractPayload {
    CustodyProducerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
        supplemental_valid_cases: overrides.supplemental_valid_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_custody_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyProducerContractSuccessReturnOverrides {
    /// Optional replacement replayed regression count.
    pub replayed_regression_count: Option<u32>,
    /// Optional replacement supplemental case count.
    pub supplemental_case_count: Option<u32>,
    /// Optional replacement generated sample count.
    pub generated_sample_count: Option<u32>,
    /// Optional replacement verified output count.
    pub verified_output_count: Option<u32>,
}

/// Builds a [`CustodyProducerContractSuccessReturn`] defaulting to [`DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT`] verified outputs.
#[must_use]
pub fn build_custody_producer_contract_success_return(
    overrides: CustodyProducerContractSuccessReturnOverrides,
) -> CustodyProducerContractSuccessReturn {
    let generated_sample_count = overrides
        .generated_sample_count
        .unwrap_or(DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT);
    CustodyProducerContractSuccessReturn {
        replayed_regression_count: overrides.replayed_regression_count.unwrap_or(0_u32),
        supplemental_case_count: overrides.supplemental_case_count.unwrap_or(0_u32),
        generated_sample_count,
        verified_output_count: overrides
            .verified_output_count
            .unwrap_or(generated_sample_count),
    }
}

/// Optional field overrides for [`build_custody_producer_failure_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyProducerFailureSummaryOverrides {
    /// Optional replacement [`CustodyProducerContractCheck`].
    pub check: Option<CustodyProducerContractCheck>,
    /// Optional replacement [`CustodyIdentifier`].
    pub identifier: Option<CustodyIdentifier>,
    /// Optional replacement [`CustodyOperationKind`].
    pub operation_kind: Option<CustodyOperationKind>,
    /// Optional replacement [`DeviceRole`].
    pub device_role: Option<DeviceRole>,
    /// Optional replacement case index.
    pub case_index: Option<u32>,
}

/// Builds a [`CustodyProducerFailureSummary`] defaulting to `EmittedFormMatchesAcceptance` on `Keyring` `Root` `ProvisionRootAuthority`.
#[must_use]
pub fn build_custody_producer_failure_summary(
    overrides: CustodyProducerFailureSummaryOverrides,
) -> CustodyProducerFailureSummary {
    CustodyProducerFailureSummary {
        check: overrides
            .check
            .unwrap_or(CustodyProducerContractCheck::EmittedFormMatchesAcceptance),
        identifier: overrides.identifier.unwrap_or(CustodyIdentifier::Keyring),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CustodyOperationKind::ProvisionRootAuthority),
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        case_index: overrides.case_index.unwrap_or(0_u32),
    }
}

/// Optional field overrides for [`build_custody_consumer_sample_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyConsumerSampleCaseOverrides {
    /// Optional replacement case index.
    pub case_index: Option<u32>,
    /// Optional replacement [`CustodyConsumerContractCheck`].
    pub check: Option<CustodyConsumerContractCheck>,
    /// Optional replacement [`CustodyConsumerCaseExpectation`].
    pub expectation: Option<CustodyConsumerCaseExpectation>,
    /// Optional replacement [`CustodyCallParams`].
    pub params: Option<CustodyCallParams>,
    /// Optional replacement [`CustodyCallPayload`].
    pub payload: Option<CustodyCallPayload>,
    /// Optional replacement expected [`CustodyUnconsumedInputs`].
    pub expected_unconsumed_inputs: Option<CustodyUnconsumedInputs>,
}

/// Builds a valid [`CustodyConsumerSampleCase`] defaulting to `AcceptValid` on `ProvisionRootAuthority` with empty expected unconsumed inputs.
#[must_use]
pub fn build_custody_consumer_sample_case(
    overrides: CustodyConsumerSampleCaseOverrides,
) -> CustodyConsumerSampleCase {
    CustodyConsumerSampleCase {
        case_index: overrides.case_index.unwrap_or(0_u32),
        check: overrides
            .check
            .unwrap_or(CustodyConsumerContractCheck::AcceptedInputSucceeds),
        expectation: overrides
            .expectation
            .unwrap_or(CustodyConsumerCaseExpectation::AcceptValid),
        params: overrides
            .params
            .unwrap_or_else(|| build_custody_call_params(CustodyCallParamsOverrides::default())),
        payload: overrides
            .payload
            .unwrap_or_else(|| build_custody_call_payload(CustodyCallPayloadOverrides::default())),
        expected_unconsumed_inputs: overrides.expected_unconsumed_inputs.unwrap_or_else(|| {
            CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                slots: CustodyUnconsumedSlotSet::Empty,
            })
        }),
    }
}

/// Optional field overrides for [`build_custody_consumer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct CustodyConsumerContractDepsOverrides {
    /// Optional replacement [`CustodyCallDeps`].
    pub call_deps: Option<CustodyCallDeps>,
}

/// Builds a [`CustodyConsumerContractDeps`] wrapping `call_deps` (or an empty [`CustodyCallDeps`] by default).
#[must_use]
pub fn build_custody_consumer_contract_deps(
    overrides: CustodyConsumerContractDepsOverrides,
) -> CustodyConsumerContractDeps {
    CustodyConsumerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_custody_call_deps(CustodyCallDepsOverrides::default())),
    }
}

/// Optional field overrides for [`build_custody_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyConsumerContractParamsOverrides {
    /// Optional replacement [`CustodyIdentifier`].
    pub identifier: Option<CustodyIdentifier>,
    /// Optional replacement deterministic RNG seed.
    pub seed: Option<u64>,
    /// Optional replacement sample count.
    pub sample_count: Option<u32>,
}

/// Builds a valid [`CustodyConsumerContractParams`] defaulting to `Keyring`, seed `1`, and [`DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT`].
#[must_use]
pub fn build_custody_consumer_contract_params(
    overrides: CustodyConsumerContractParamsOverrides,
) -> CustodyConsumerContractParams {
    CustodyConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(CustodyIdentifier::Keyring),
        seed: overrides.seed.unwrap_or(1_u64),
        sample_count: overrides
            .sample_count
            .unwrap_or(DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT),
    }
}

/// Optional field overrides for [`build_custody_consumer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyConsumerContractPayloadOverrides {
    /// Optional replacement persisted regression cases.
    pub regression_cases: Option<Vec<CustodyConsumerSampleCase>>,
    /// Optional replacement supplemental cases.
    pub supplemental_cases: Option<Vec<CustodyConsumerSampleCase>>,
}

/// Builds a [`CustodyConsumerContractPayload`] defaulting to empty regression and supplemental case lists.
#[must_use]
pub fn build_custody_consumer_contract_payload(
    overrides: CustodyConsumerContractPayloadOverrides,
) -> CustodyConsumerContractPayload {
    CustodyConsumerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
        supplemental_cases: overrides.supplemental_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_custody_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyConsumerContractSuccessReturnOverrides {
    /// Optional replacement replayed regression count.
    pub replayed_regression_count: Option<u32>,
    /// Optional replacement supplemental case count.
    pub supplemental_case_count: Option<u32>,
    /// Optional replacement accepted case count.
    pub accepted_case_count: Option<u32>,
    /// Optional replacement refused descriptor count.
    pub refused_descriptor_count: Option<u32>,
    /// Optional replacement boundary check count.
    pub boundary_check_count: Option<u32>,
    /// Optional replacement malformed refusal count.
    pub malformed_refusal_count: Option<u32>,
}

/// Builds a [`CustodyConsumerContractSuccessReturn`] defaulting to [`DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT`] across all four generated categories.
#[must_use]
pub fn build_custody_consumer_contract_success_return(
    overrides: CustodyConsumerContractSuccessReturnOverrides,
) -> CustodyConsumerContractSuccessReturn {
    CustodyConsumerContractSuccessReturn {
        replayed_regression_count: overrides.replayed_regression_count.unwrap_or(0_u32),
        supplemental_case_count: overrides.supplemental_case_count.unwrap_or(0_u32),
        accepted_case_count: overrides
            .accepted_case_count
            .unwrap_or(DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT),
        refused_descriptor_count: overrides
            .refused_descriptor_count
            .unwrap_or(DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT),
        boundary_check_count: overrides
            .boundary_check_count
            .unwrap_or(DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT),
        malformed_refusal_count: overrides
            .malformed_refusal_count
            .unwrap_or(DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT),
    }
}

/// Optional field overrides for [`build_custody_consumer_failure_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyConsumerFailureSummaryOverrides {
    /// Optional replacement [`CustodyConsumerContractCheck`].
    pub check: Option<CustodyConsumerContractCheck>,
    /// Optional replacement [`CustodyIdentifier`].
    pub identifier: Option<CustodyIdentifier>,
    /// Optional replacement [`CustodyOperationKind`].
    pub operation_kind: Option<CustodyOperationKind>,
    /// Optional replacement [`DeviceRole`].
    pub device_role: Option<DeviceRole>,
    /// Optional replacement case index.
    pub case_index: Option<u32>,
}

/// Builds a [`CustodyConsumerFailureSummary`] defaulting to `AcceptedInputSucceeds` on `Keyring` `Root` `ProvisionRootAuthority`.
#[must_use]
pub fn build_custody_consumer_failure_summary(
    overrides: CustodyConsumerFailureSummaryOverrides,
) -> CustodyConsumerFailureSummary {
    CustodyConsumerFailureSummary {
        check: overrides
            .check
            .unwrap_or(CustodyConsumerContractCheck::AcceptedInputSucceeds),
        identifier: overrides.identifier.unwrap_or(CustodyIdentifier::Keyring),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CustodyOperationKind::ProvisionRootAuthority),
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        case_index: overrides.case_index.unwrap_or(0_u32),
    }
}
