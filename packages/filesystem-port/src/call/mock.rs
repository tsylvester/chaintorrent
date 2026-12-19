//! Reusable `test-support` builders (`*Overrides` and `build_*`), deterministic [`MockFilesystemPort`], and zero-extra-parameter function mocks for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use crate::declaration::{
    FilesystemDeclaration, FilesystemIdentifier, FilesystemOutputFormDescriptor,
    FilesystemStagePlanParams, build_filesystem_stage_plan_params,
};
use crate::port::{
    FilesystemOutputOverrides, FilesystemPortCallPayload, SharedFilesystemPortRef,
    build_filesystem_output,
};

use super::interface::{
    CallFilesystemDeps, DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES, FilesystemCallFuture,
    FilesystemCallParams, FilesystemConsumerContractFuture, FilesystemConsumerContractParams,
    FilesystemConsumerContractPayload, FilesystemConsumerContractSuccessReturn,
    FilesystemMemberBinding, FilesystemProducerContractFuture, FilesystemProducerContractParams,
    FilesystemProducerContractPayload, FilesystemProducerContractSuccessReturn,
};

pub use super::mock_port::{
    MockFilesystemPort, MockFilesystemPortOverrides, build_mock_filesystem_port,
};

const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x51_u8; 32];

/// Optional field overrides for [`build_filesystem_member_binding`] (both borrowed handles are taken as handed leading parameters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemMemberBindingOverrides;

/// Builds a valid [`FilesystemMemberBinding`] pairing handed `declaration` and `port` borrows.
#[must_use]
pub fn build_filesystem_member_binding<'port>(
    declaration: &'port FilesystemDeclaration,
    port: SharedFilesystemPortRef<'port>,
    _overrides: FilesystemMemberBindingOverrides,
) -> FilesystemMemberBinding<'port> {
    FilesystemMemberBinding { declaration, port }
}

/// Optional field overrides for [`build_call_filesystem_deps`].
#[derive(Clone, Debug, Default)]
pub struct CallFilesystemDepsOverrides<'port> {
    /// Optional replacement deterministic member binding map.
    pub members: Option<BTreeMap<FilesystemIdentifier, FilesystemMemberBinding<'port>>>,
}

/// Builds a valid [`CallFilesystemDeps`] registering handed `(declaration, port)` under `declaration.identifier()` unless overridden.
#[must_use]
pub fn build_call_filesystem_deps<'port>(
    declaration: &'port FilesystemDeclaration,
    port: SharedFilesystemPortRef<'port>,
    overrides: CallFilesystemDepsOverrides<'port>,
) -> CallFilesystemDeps<'port> {
    let members = overrides.members.unwrap_or_else(|| {
        BTreeMap::from([(
            declaration.identifier(),
            build_filesystem_member_binding(declaration, port, FilesystemMemberBindingOverrides),
        )])
    });
    CallFilesystemDeps { members }
}

/// Optional field overrides for [`build_filesystem_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCallParamsOverrides {
    /// Optional replacement [`FilesystemIdentifier`].
    pub identifier: Option<FilesystemIdentifier>,
    /// Optional replacement [`FilesystemStagePlanParams`].
    pub plan_params: Option<FilesystemStagePlanParams>,
}

/// Builds a valid [`FilesystemCallParams`] defaulting to [`FilesystemIdentifier::Os`] and default stage plan parameters.
#[must_use]
pub fn build_filesystem_call_params(
    overrides: FilesystemCallParamsOverrides,
) -> FilesystemCallParams {
    FilesystemCallParams {
        identifier: overrides.identifier.unwrap_or(FilesystemIdentifier::Os),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_filesystem_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_filesystem_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemProducerContractParamsOverrides {
    /// Optional replacement [`FilesystemIdentifier`].
    pub identifier: Option<FilesystemIdentifier>,
    /// Optional replacement `sample_case_count`.
    pub sample_case_count: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds a valid [`FilesystemProducerContractParams`] with bounded default sample count (`16`) and deterministic seed.
#[must_use]
pub fn build_filesystem_producer_contract_params(
    overrides: FilesystemProducerContractParamsOverrides,
) -> FilesystemProducerContractParams {
    FilesystemProducerContractParams {
        identifier: overrides.identifier.unwrap_or(FilesystemIdentifier::Os),
        sample_case_count: overrides
            .sample_case_count
            .unwrap_or(DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_filesystem_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemProducerContractPayloadOverrides {
    /// Optional replacement `admitted_stage_plans` sequence.
    pub admitted_stage_plans: Option<Vec<FilesystemStagePlanParams>>,
}

/// Builds a valid [`FilesystemProducerContractPayload`] defaulting to one admitted `ConfigurationStore` atomic-write stage plan.
#[must_use]
pub fn build_filesystem_producer_contract_payload(
    overrides: FilesystemProducerContractPayloadOverrides,
) -> FilesystemProducerContractPayload {
    FilesystemProducerContractPayload {
        admitted_stage_plans: overrides
            .admitted_stage_plans
            .unwrap_or_else(|| vec![build_filesystem_stage_plan_params(Default::default())]),
    }
}

/// Optional field overrides for [`build_filesystem_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemProducerContractSuccessReturnOverrides {
    /// Optional replacement `verified_fresh_cases`.
    pub verified_fresh_cases: Option<u32>,
    /// Optional replacement `verified_resume_cases`.
    pub verified_resume_cases: Option<u32>,
}

/// Builds a valid [`FilesystemProducerContractSuccessReturn`].
#[must_use]
pub fn build_filesystem_producer_contract_success_return(
    overrides: FilesystemProducerContractSuccessReturnOverrides,
) -> FilesystemProducerContractSuccessReturn {
    FilesystemProducerContractSuccessReturn {
        verified_fresh_cases: overrides
            .verified_fresh_cases
            .unwrap_or(DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES),
        verified_resume_cases: overrides.verified_resume_cases.unwrap_or(0_u32),
    }
}

/// Optional field overrides for [`build_filesystem_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemConsumerContractParamsOverrides {
    /// Optional replacement [`FilesystemIdentifier`].
    pub identifier: Option<FilesystemIdentifier>,
    /// Optional replacement `sample_case_count`.
    pub sample_case_count: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds a valid [`FilesystemConsumerContractParams`] with bounded default sample count (`16`) and deterministic seed.
#[must_use]
pub fn build_filesystem_consumer_contract_params(
    overrides: FilesystemConsumerContractParamsOverrides,
) -> FilesystemConsumerContractParams {
    FilesystemConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(FilesystemIdentifier::Os),
        sample_case_count: overrides
            .sample_case_count
            .unwrap_or(DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_filesystem_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemConsumerContractPayloadOverrides {
    /// Optional replacement `admitted_stage_plans` sequence.
    pub admitted_stage_plans: Option<Vec<FilesystemStagePlanParams>>,
}

/// Builds a valid [`FilesystemConsumerContractPayload`] defaulting to one admitted `ConfigurationStore` atomic-write stage plan.
#[must_use]
pub fn build_filesystem_consumer_contract_payload(
    overrides: FilesystemConsumerContractPayloadOverrides,
) -> FilesystemConsumerContractPayload {
    FilesystemConsumerContractPayload {
        admitted_stage_plans: overrides
            .admitted_stage_plans
            .unwrap_or_else(|| vec![build_filesystem_stage_plan_params(Default::default())]),
    }
}

/// Optional field overrides for [`build_filesystem_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemConsumerContractSuccessReturnOverrides {
    /// Optional replacement `verified_accepted_cases`.
    pub verified_accepted_cases: Option<u32>,
    /// Optional replacement `verified_unaccepted_descriptor_refusals`.
    pub verified_unaccepted_descriptor_refusals: Option<u32>,
    /// Optional replacement `verified_boundary_cases`.
    pub verified_boundary_cases: Option<u32>,
    /// Optional replacement `verified_malformed_value_refusals`.
    pub verified_malformed_value_refusals: Option<u32>,
}

/// Builds a valid [`FilesystemConsumerContractSuccessReturn`].
#[must_use]
pub fn build_filesystem_consumer_contract_success_return(
    overrides: FilesystemConsumerContractSuccessReturnOverrides,
) -> FilesystemConsumerContractSuccessReturn {
    FilesystemConsumerContractSuccessReturn {
        verified_accepted_cases: overrides
            .verified_accepted_cases
            .unwrap_or(DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES),
        verified_unaccepted_descriptor_refusals: overrides
            .verified_unaccepted_descriptor_refusals
            .unwrap_or(DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES),
        verified_boundary_cases: overrides
            .verified_boundary_cases
            .unwrap_or(DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES),
        verified_malformed_value_refusals: overrides
            .verified_malformed_value_refusals
            .unwrap_or(0_u32),
    }
}

/// Production-typed function mock matching [`super::CallFilesystemFn`] with zero extra parameters.
pub fn mock_call_filesystem<'a, 'port>(
    _deps: &'a CallFilesystemDeps<'port>,
    params: FilesystemCallParams,
    _payload: FilesystemPortCallPayload,
) -> FilesystemCallFuture<'a> {
    let output_form = FilesystemOutputFormDescriptor::from_admitted_stage(&params.plan_params);
    let output = build_filesystem_output(FilesystemOutputOverrides {
        output_form: Some(output_form),
        ..Default::default()
    });
    Box::pin(async move { Ok(output) })
}

/// Production-typed function mock matching [`super::RunFilesystemProducerContractFn`] with zero extra parameters.
pub fn mock_run_filesystem_producer_contract<'a, 'port>(
    _deps: &'a CallFilesystemDeps<'port>,
    _params: FilesystemProducerContractParams,
    _payload: FilesystemProducerContractPayload,
) -> FilesystemProducerContractFuture<'a> {
    let outcome = build_filesystem_producer_contract_success_return(Default::default());
    Box::pin(async move { Ok(outcome) })
}

/// Production-typed function mock matching [`super::RunFilesystemConsumerContractFn`] with zero extra parameters.
pub fn mock_run_filesystem_consumer_contract<'a, 'port>(
    _deps: &'a CallFilesystemDeps<'port>,
    _params: FilesystemConsumerContractParams,
    _payload: FilesystemConsumerContractPayload,
) -> FilesystemConsumerContractFuture<'a> {
    let outcome = build_filesystem_consumer_contract_success_return(Default::default());
    Box::pin(async move { Ok(outcome) })
}
