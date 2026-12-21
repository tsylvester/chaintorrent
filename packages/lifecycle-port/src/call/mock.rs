//! Reusable `test-support` owned-object `Overrides` structs, `build_*` builders, and standalone function mocks for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor,
    LifecycleCommandProductConstructorParamsOverrides, LifecycleFamilyOutputOverrides,
    LifecycleIdentifier, LifecycleMemberDeclaration, LifecycleMemberDeclarationParamsOverrides,
    LifecycleStagePlanParams, LifecycleStagePlanVerifiedParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides, build_lifecycle_command_product,
    build_lifecycle_family_output, build_lifecycle_member_declaration,
    build_lifecycle_stage_plan_params, build_single_use_lifecycle_authorization_product,
};
use crate::port::{ILifecyclePort, LifecycleCallFuture, LifecyclePayload};

use super::interface::{LifecycleCallDeps, LifecycleCallParams, LifecycleRegisteredMember};
use super::interface_contract::{
    DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM, LifecycleConsumerContractFuture,
    LifecycleConsumerContractParams, LifecycleConsumerContractPayload,
    LifecycleConsumerContractSuccessReturn, LifecycleContractCheck,
    LifecycleContractRegressionCase, LifecycleProducerContractFuture,
    LifecycleProducerContractParams, LifecycleProducerContractPayload,
    LifecycleProducerContractSuccessReturn,
};

const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x5A_u8; 32];

/// Optional field overrides for [`build_lifecycle_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleRegisteredMemberOverrides {
    /// Optional replacement static member capability and finality declaration.
    pub declaration: Option<LifecycleMemberDeclaration>,
}

/// Builds a valid move-only [`LifecycleRegisteredMember`] taking the handed [`ILifecyclePort`] ahead of `overrides`.
#[must_use]
pub fn build_lifecycle_registered_member(
    port: Box<dyn ILifecyclePort>,
    overrides: LifecycleRegisteredMemberOverrides,
) -> LifecycleRegisteredMember {
    LifecycleRegisteredMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default())
        }),
        port,
    }
}

/// Optional field overrides for [`build_lifecycle_call_deps`].
#[derive(Debug, Default)]
pub struct LifecycleCallDepsOverrides {
    /// Optional replacement registered member table keyed by [`LifecycleIdentifier`].
    pub members: Option<BTreeMap<LifecycleIdentifier, LifecycleRegisteredMember>>,
}

/// Builds valid [`LifecycleCallDeps`] defaulting `members` to an empty `BTreeMap`.
#[must_use]
pub fn build_lifecycle_call_deps(overrides: LifecycleCallDepsOverrides) -> LifecycleCallDeps {
    LifecycleCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_lifecycle_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleCallParamsOverrides {
    /// Optional replacement selected [`LifecycleIdentifier`].
    pub identifier: Option<LifecycleIdentifier>,
    /// Optional replacement fold-admitted [`LifecycleStagePlanParams`].
    pub plan_params: Option<LifecycleStagePlanParams>,
}

/// Builds valid [`LifecycleCallParams`] defaulting `identifier` to `Systemd` and `plan_params` via [`build_lifecycle_stage_plan_params`].
#[must_use]
pub fn build_lifecycle_call_params(overrides: LifecycleCallParamsOverrides) -> LifecycleCallParams {
    LifecycleCallParams {
        identifier: overrides.identifier.unwrap_or(LifecycleIdentifier::Systemd),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default())
        }),
    }
}

/// Standalone function mock matching [`super::LifecycleCallFn`] with zero extra parameters.
#[must_use]
pub fn mock_call_lifecycle<'a>(
    _deps: &'a LifecycleCallDeps,
    _params: LifecycleCallParams,
    _payload: LifecyclePayload,
) -> LifecycleCallFuture<'a> {
    Box::pin(std::future::ready(Ok(build_lifecycle_family_output(
        LifecycleFamilyOutputOverrides::default(),
    ))))
}

/// Optional field overrides for [`build_lifecycle_contract_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleContractRegressionCaseOverrides {
    /// Optional replacement contract check label.
    pub check: Option<LifecycleContractCheck>,
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<LifecycleStagePlanParams>,
    /// Optional replacement narrowed non-`SagaRun` idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement closed command form descriptor.
    pub command_form: Option<LifecycleCommandFormDescriptor>,
    /// Optional replacement raw encoded command bytes.
    pub raw_command_bytes: Option<Vec<u8>>,
    /// Optional replacement authorization slot descriptor.
    pub authorization_slot: Option<LifecycleAuthorizationSlotForm>,
    /// Optional replacement optional raw authorization bytes (`Some(None)` clears authorization bytes).
    pub raw_authorization_bytes: Option<Option<Vec<u8>>>,
    /// Optional replacement optional explicit single-use wrapper form (`Some(None)` clears it).
    pub authorization_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `ResumeByKey` flag.
    pub resume_by_key: Option<bool>,
}

/// Builds a valid [`LifecycleContractRegressionCase`] defaulting to a matching `Compensable` `InstallService` command and single-use authorization pair.
#[must_use]
pub fn build_lifecycle_contract_regression_case(
    overrides: LifecycleContractRegressionCaseOverrides,
) -> LifecycleContractRegressionCase {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default())
    });
    LifecycleContractRegressionCase {
        check: overrides
            .check
            .unwrap_or(LifecycleContractCheck::ProducerAcceptedCallSucceeds),
        plan_params,
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        command_form: overrides
            .command_form
            .unwrap_or_else(|| plan_params.expected_command_form()),
        raw_command_bytes: overrides.raw_command_bytes.unwrap_or_else(|| {
            build_lifecycle_command_product(
                LifecycleCommandProductConstructorParamsOverrides::default(),
            )
            .encoded_bytes()
            .to_vec()
        }),
        authorization_slot: overrides
            .authorization_slot
            .unwrap_or_else(|| plan_params.authorization_slot()),
        raw_authorization_bytes: overrides.raw_authorization_bytes.unwrap_or_else(|| {
            Some(
                build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                )
                .encoded_bytes()
                .to_vec(),
            )
        }),
        authorization_single_use_form: overrides.authorization_single_use_form.unwrap_or(None),
        resume_by_key: overrides.resume_by_key.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_lifecycle_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleProducerContractParamsOverrides {
    /// Optional replacement lifecycle member identifier.
    pub identifier: Option<LifecycleIdentifier>,
    /// Optional replacement per-form sample count.
    pub cases_per_form: Option<u32>,
}

/// Builds valid [`LifecycleProducerContractParams`] defaulting `identifier` to `Systemd` and `cases_per_form` to [`DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM`].
#[must_use]
pub fn build_lifecycle_producer_contract_params(
    overrides: LifecycleProducerContractParamsOverrides,
) -> LifecycleProducerContractParams {
    LifecycleProducerContractParams {
        identifier: overrides.identifier.unwrap_or(LifecycleIdentifier::Systemd),
        cases_per_form: overrides
            .cases_per_form
            .unwrap_or(DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM),
    }
}

/// Optional field overrides for [`build_lifecycle_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleProducerContractPayloadOverrides {
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement persisted regression fixtures.
    pub regression_cases: Option<Vec<LifecycleContractRegressionCase>>,
}

/// Builds valid [`LifecycleProducerContractPayload`] with a deterministic seed and empty `regression_cases`.
#[must_use]
pub fn build_lifecycle_producer_contract_payload(
    overrides: LifecycleProducerContractPayloadOverrides,
) -> LifecycleProducerContractPayload {
    LifecycleProducerContractPayload {
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_lifecycle_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleProducerContractSuccessReturnOverrides {
    /// Optional replacement verified lifecycle member identifier.
    pub member: Option<LifecycleIdentifier>,
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`LifecycleProducerContractSuccessReturn`].
#[must_use]
pub fn build_lifecycle_producer_contract_success_return(
    overrides: LifecycleProducerContractSuccessReturnOverrides,
) -> LifecycleProducerContractSuccessReturn {
    LifecycleProducerContractSuccessReturn {
        member: overrides.member.unwrap_or(LifecycleIdentifier::Systemd),
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Standalone function mock matching [`super::LifecycleProducerContractFn`] with zero extra parameters.
#[must_use]
pub fn mock_run_lifecycle_producer_contract<'a>(
    _deps: &'a LifecycleCallDeps,
    _params: LifecycleProducerContractParams,
    _payload: LifecycleProducerContractPayload,
) -> LifecycleProducerContractFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_lifecycle_producer_contract_success_return(
            LifecycleProducerContractSuccessReturnOverrides::default(),
        ),
    )))
}

/// Optional field overrides for [`build_lifecycle_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleConsumerContractParamsOverrides {
    /// Optional replacement lifecycle member identifier.
    pub identifier: Option<LifecycleIdentifier>,
    /// Optional replacement per-form sample count.
    pub cases_per_form: Option<u32>,
}

/// Builds valid [`LifecycleConsumerContractParams`] defaulting `identifier` to `Systemd` and `cases_per_form` to [`DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM`].
#[must_use]
pub fn build_lifecycle_consumer_contract_params(
    overrides: LifecycleConsumerContractParamsOverrides,
) -> LifecycleConsumerContractParams {
    LifecycleConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(LifecycleIdentifier::Systemd),
        cases_per_form: overrides
            .cases_per_form
            .unwrap_or(DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM),
    }
}

/// Optional field overrides for [`build_lifecycle_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleConsumerContractPayloadOverrides {
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement persisted regression fixtures.
    pub regression_cases: Option<Vec<LifecycleContractRegressionCase>>,
}

/// Builds valid [`LifecycleConsumerContractPayload`] with a deterministic seed and empty `regression_cases`.
#[must_use]
pub fn build_lifecycle_consumer_contract_payload(
    overrides: LifecycleConsumerContractPayloadOverrides,
) -> LifecycleConsumerContractPayload {
    LifecycleConsumerContractPayload {
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_lifecycle_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleConsumerContractSuccessReturnOverrides {
    /// Optional replacement verified lifecycle member identifier.
    pub member: Option<LifecycleIdentifier>,
    /// Optional replacement verified accepted case count.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement verified refusal case count.
    pub refusal_cases_verified: Option<usize>,
}

/// Builds a valid [`LifecycleConsumerContractSuccessReturn`].
#[must_use]
pub fn build_lifecycle_consumer_contract_success_return(
    overrides: LifecycleConsumerContractSuccessReturnOverrides,
) -> LifecycleConsumerContractSuccessReturn {
    LifecycleConsumerContractSuccessReturn {
        member: overrides.member.unwrap_or(LifecycleIdentifier::Systemd),
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(1),
        refusal_cases_verified: overrides.refusal_cases_verified.unwrap_or(1),
    }
}

/// Standalone function mock matching [`super::LifecycleConsumerContractFn`] with zero extra parameters.
#[must_use]
pub fn mock_run_lifecycle_consumer_contract<'a>(
    _deps: &'a LifecycleCallDeps,
    _params: LifecycleConsumerContractParams,
    _payload: LifecycleConsumerContractPayload,
) -> LifecycleConsumerContractFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_lifecycle_consumer_contract_success_return(
            LifecycleConsumerContractSuccessReturnOverrides::default(),
        ),
    )))
}
