//! Reusable `test-support` builders and function mocks for [`super`].

#![allow(clippy::expect_used)]

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::declaration::{
    KemIdentifier, KemInputSlot, KemMemberDeclaration,
    KemMemberDeclarationConstructorParamsOverrides, KemOperation, KemStagePlanParams,
    KemStagePlanParamsOverrides, build_kem_member_declaration, build_kem_stage_plan_params,
};
use crate::port::{
    KemPortCallFuture, KemPortInput, KemPortOutput, KemSetupInputOverrides,
    KemSetupOutputOverrides, build_kem_setup_input, build_kem_setup_output,
};

use super::interface::{
    DeterministicTestKemMember, KemCallDeps, KemCallParams, KemCallPayload,
    KemConsumerContractDeps, KemConsumerContractFuture, KemConsumerContractParams,
    KemConsumerContractPayload, KemConsumerContractSuccessReturn, KemContractCaseKind,
    KemContractRegressionCase, KemInvocationEnvelope, KemMemberMap, KemPortMember,
    KemProducerContractDeps, KemProducerContractFuture, KemProducerContractParams,
    KemProducerContractPayload, KemProducerContractSuccessReturn,
};

/// Optional field overrides for [`build_kem_call_deps`].
#[derive(Clone, Default)]
pub struct KemCallDepsOverrides {
    /// Optional replacement [`KemMemberMap`].
    pub members: Option<KemMemberMap>,
}

impl std::fmt::Debug for KemCallDepsOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Option<Vec<&'static str>> = self
            .members
            .as_ref()
            .map(|map| map.keys().copied().map(KemIdentifier::name).collect());
        f.debug_struct("KemCallDepsOverrides")
            .field("members", &keys)
            .finish()
    }
}

/// Builds valid [`KemCallDeps`] defaulting `members` across all seven [`KemIdentifier::ALL`] variants to [`DeterministicTestKemMember::new`].
#[must_use]
pub fn build_kem_call_deps(overrides: KemCallDepsOverrides) -> KemCallDeps {
    let members = overrides.members.unwrap_or_else(|| {
        KemIdentifier::ALL
            .into_iter()
            .map(|id| {
                let member: KemPortMember = Arc::new(DeterministicTestKemMember::new(id));
                (id, member)
            })
            .collect()
    });
    KemCallDeps { members }
}

/// Optional field overrides for [`build_kem_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemCallParamsOverrides {
    /// Optional replacement [`KemIdentifier`].
    pub identifier: Option<KemIdentifier>,
    /// Optional replacement [`KemStagePlanParams`].
    pub plan_params: Option<KemStagePlanParams>,
}

/// Builds valid [`KemCallParams`] defaulting to [`KemIdentifier::C12MpCat5`] and [`KemOperation::Setup`] under [`IdentityScope::Asset`].
#[must_use]
pub fn build_kem_call_params(overrides: KemCallParamsOverrides) -> KemCallParams {
    KemCallParams {
        identifier: overrides.identifier.unwrap_or(KemIdentifier::C12MpCat5),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Setup),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })
        }),
    }
}

/// Optional field overrides for [`build_kem_call_payload`].
#[derive(Debug, Default)]
pub struct KemCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`KemInvocationEnvelope`].
    pub envelope: Option<KemInvocationEnvelope>,
}

/// Builds a valid move-only [`KemCallPayload`] composing [`build_stage_idempotency_key`] and [`build_kem_setup_input`].
#[must_use]
pub fn build_kem_call_payload(overrides: KemCallPayloadOverrides) -> KemCallPayload {
    KemCallPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            KemInvocationEnvelope::Fresh(KemPortInput::Setup(build_kem_setup_input(
                KemSetupInputOverrides::default(),
            )))
        }),
    }
}

/// Standalone function mock matching [`super::KemCallFn`] with zero extra parameters, returning a built [`KemPortOutput::Setup`].
pub fn mock_call_kem<'a>(
    _deps: &'a KemCallDeps,
    _params: KemCallParams,
    _payload: KemCallPayload,
) -> KemPortCallFuture<'a> {
    Box::pin(std::future::ready(Ok(KemPortOutput::Setup(
        build_kem_setup_output(KemSetupOutputOverrides::default()),
    ))))
}

/// Optional field overrides for [`build_kem_contract_regression_case`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemContractRegressionCaseOverrides {
    /// Optional replacement [`KemContractCaseKind`].
    pub case_kind: Option<KemContractCaseKind>,
    /// Optional replacement [`KemOperation`].
    pub operation: Option<KemOperation>,
    /// Optional replacement [`IdentityScope`].
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement `Option<DeliveryPurpose>`.
    pub delivery_purpose: Option<Option<DeliveryPurpose>>,
    /// Optional replacement `Option<KemInputSlot>`.
    pub target_slot: Option<Option<KemInputSlot>>,
    /// Optional replacement deterministic `u64` sample seed.
    pub sample_seed: Option<u64>,
    /// Optional replacement `u32` shrink step count.
    pub shrink_step: Option<u32>,
}

/// Builds a valid [`KemContractRegressionCase`].
#[must_use]
pub fn build_kem_contract_regression_case(
    overrides: KemContractRegressionCaseOverrides,
) -> KemContractRegressionCase {
    let operation = overrides.operation.unwrap_or(KemOperation::Setup);
    let default_purpose = match operation {
        KemOperation::Issue => Some(DeliveryPurpose::Mint),
        KemOperation::Reissue => Some(DeliveryPurpose::Resale),
        KemOperation::Setup | KemOperation::Encapsulate | KemOperation::Decapsulate => None,
    };
    KemContractRegressionCase {
        case_kind: overrides
            .case_kind
            .unwrap_or(KemContractCaseKind::ValidLifecycleAndRelatedTuples),
        operation,
        identity_scope: overrides.identity_scope.unwrap_or(IdentityScope::Asset),
        delivery_purpose: overrides.delivery_purpose.unwrap_or(default_purpose),
        target_slot: overrides.target_slot.unwrap_or(None),
        sample_seed: overrides.sample_seed.unwrap_or(0x4B45_4D5F_5345_4544_u64),
        shrink_step: overrides.shrink_step.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_kem_producer_contract_deps`].
#[derive(Clone, Default)]
pub struct KemProducerContractDepsOverrides {
    /// Optional replacement [`KemPortMember`].
    pub member: Option<KemPortMember>,
}

impl std::fmt::Debug for KemProducerContractDepsOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemProducerContractDepsOverrides")
            .field("has_member", &self.member.is_some())
            .finish()
    }
}

/// Builds valid [`KemProducerContractDeps`] defaulting `member` to [`DeterministicTestKemMember::new`] for [`KemIdentifier::C12MpCat5`].
#[must_use]
pub fn build_kem_producer_contract_deps(
    overrides: KemProducerContractDepsOverrides,
) -> KemProducerContractDeps {
    KemProducerContractDeps {
        member: overrides
            .member
            .unwrap_or_else(|| Arc::new(DeterministicTestKemMember::new(KemIdentifier::C12MpCat5))),
    }
}

/// Optional field overrides for [`build_kem_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemProducerContractParamsOverrides {
    /// Optional replacement [`KemMemberDeclaration`].
    pub declaration: Option<KemMemberDeclaration>,
    /// Optional replacement `cases_per_scope`.
    pub cases_per_scope: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<u64>,
}

/// Builds valid [`KemProducerContractParams`].
#[must_use]
pub fn build_kem_producer_contract_params(
    overrides: KemProducerContractParamsOverrides,
) -> KemProducerContractParams {
    KemProducerContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_kem_member_declaration(KemMemberDeclarationConstructorParamsOverrides::default())
        }),
        cases_per_scope: overrides.cases_per_scope.unwrap_or(2),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(0x5052_4F44_5F4B_454D_u64),
    }
}

/// Optional field overrides for [`build_kem_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemProducerContractPayloadOverrides {
    /// Optional replacement persisted regression list.
    pub persisted_regressions: Option<Vec<KemContractRegressionCase>>,
}

/// Builds a valid [`KemProducerContractPayload`].
#[must_use]
pub fn build_kem_producer_contract_payload(
    overrides: KemProducerContractPayloadOverrides,
) -> KemProducerContractPayload {
    KemProducerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_kem_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemProducerContractSuccessReturnOverrides {
    /// Optional replacement [`KemIdentifier`].
    pub identifier: Option<KemIdentifier>,
    /// Optional replacement `replayed_regressions`.
    pub replayed_regressions: Option<u32>,
    /// Optional replacement `executed_cases`.
    pub executed_cases: Option<u32>,
}

/// Builds a valid [`KemProducerContractSuccessReturn`].
#[must_use]
pub fn build_kem_producer_contract_success_return(
    overrides: KemProducerContractSuccessReturnOverrides,
) -> KemProducerContractSuccessReturn {
    KemProducerContractSuccessReturn {
        identifier: overrides.identifier.unwrap_or(KemIdentifier::C12MpCat5),
        replayed_regressions: overrides.replayed_regressions.unwrap_or(0),
        executed_cases: overrides.executed_cases.unwrap_or(2),
    }
}

/// Standalone function mock matching [`super::KemProducerContractFn`].
pub fn mock_run_kem_producer_contract<'a>(
    _deps: &'a KemProducerContractDeps,
    _params: KemProducerContractParams,
    _payload: KemProducerContractPayload,
) -> KemProducerContractFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_kem_producer_contract_success_return(
            KemProducerContractSuccessReturnOverrides::default(),
        ),
    )))
}

/// Optional field overrides for [`build_kem_consumer_contract_deps`].
#[derive(Clone, Default)]
pub struct KemConsumerContractDepsOverrides {
    /// Optional replacement [`KemPortMember`].
    pub member: Option<KemPortMember>,
}

impl std::fmt::Debug for KemConsumerContractDepsOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemConsumerContractDepsOverrides")
            .field("has_member", &self.member.is_some())
            .finish()
    }
}

/// Builds valid [`KemConsumerContractDeps`] defaulting `member` to [`DeterministicTestKemMember::new`] for [`KemIdentifier::C12MpCat5`].
#[must_use]
pub fn build_kem_consumer_contract_deps(
    overrides: KemConsumerContractDepsOverrides,
) -> KemConsumerContractDeps {
    KemConsumerContractDeps {
        member: overrides
            .member
            .unwrap_or_else(|| Arc::new(DeterministicTestKemMember::new(KemIdentifier::C12MpCat5))),
    }
}

/// Optional field overrides for [`build_kem_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemConsumerContractParamsOverrides {
    /// Optional replacement [`KemMemberDeclaration`].
    pub declaration: Option<KemMemberDeclaration>,
    /// Optional replacement `cases_per_check`.
    pub cases_per_check: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<u64>,
}

/// Builds valid [`KemConsumerContractParams`].
#[must_use]
pub fn build_kem_consumer_contract_params(
    overrides: KemConsumerContractParamsOverrides,
) -> KemConsumerContractParams {
    KemConsumerContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_kem_member_declaration(KemMemberDeclarationConstructorParamsOverrides::default())
        }),
        cases_per_check: overrides.cases_per_check.unwrap_or(2),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(0x434F_4E53_5F4B_454D_u64),
    }
}

/// Optional field overrides for [`build_kem_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemConsumerContractPayloadOverrides {
    /// Optional replacement persisted regression list.
    pub persisted_regressions: Option<Vec<KemContractRegressionCase>>,
}

/// Builds a valid [`KemConsumerContractPayload`].
#[must_use]
pub fn build_kem_consumer_contract_payload(
    overrides: KemConsumerContractPayloadOverrides,
) -> KemConsumerContractPayload {
    KemConsumerContractPayload {
        persisted_regressions: overrides.persisted_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_kem_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemConsumerContractSuccessReturnOverrides {
    /// Optional replacement [`KemIdentifier`].
    pub identifier: Option<KemIdentifier>,
    /// Optional replacement `replayed_regressions`.
    pub replayed_regressions: Option<u32>,
    /// Optional replacement `executed_cases`.
    pub executed_cases: Option<u32>,
}

/// Builds a valid [`KemConsumerContractSuccessReturn`].
#[must_use]
pub fn build_kem_consumer_contract_success_return(
    overrides: KemConsumerContractSuccessReturnOverrides,
) -> KemConsumerContractSuccessReturn {
    KemConsumerContractSuccessReturn {
        identifier: overrides.identifier.unwrap_or(KemIdentifier::C12MpCat5),
        replayed_regressions: overrides.replayed_regressions.unwrap_or(0),
        executed_cases: overrides.executed_cases.unwrap_or(10),
    }
}

/// Standalone function mock matching [`super::KemConsumerContractFn`].
pub fn mock_run_kem_consumer_contract<'a>(
    _deps: &'a KemConsumerContractDeps,
    _params: KemConsumerContractParams,
    _payload: KemConsumerContractPayload,
) -> KemConsumerContractFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_kem_consumer_contract_success_return(
            KemConsumerContractSuccessReturnOverrides::default(),
        ),
    )))
}
