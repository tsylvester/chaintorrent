//! Owned-object `<Type>Overrides`, `build_<type>` builders, and standalone `mock_*` function mocks for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{
    SidecarStageIdentifier, SidecarStageMemberDeclaration, SidecarStageOperationKind,
    SidecarStageOutputForm, SidecarStagePlanParams, SidecarValidationPhase,
    build_sidecar_stage_member_declaration, build_sidecar_wrap_output_form,
    build_sidecar_wrap_plan_params,
};
use crate::error::SidecarUnconsumedItemDescriptor;
use crate::port::{SharedSidecarStagePort, SidecarStageInput, build_wrap_piece_group_key_input};

use super::interface::{
    SidecarStageCallDeps, SidecarStageCallFuture, SidecarStageCallParams, SidecarStageCallPayload,
    SidecarStageInvocationEnvelope, SidecarStageRegisteredMember,
};
use super::interface_contract::{
    MalformedSidecarCallCaseStrategyParams, SidecarConsumerContractCheck,
    SidecarConsumerRefusalCategory, SidecarContractRegressionRecord, SidecarNegativeCallCase,
    SidecarStageCallCase, SidecarStageConsumerContractDeps, SidecarStageConsumerContractFuture,
    SidecarStageConsumerContractParams, SidecarStageConsumerContractPayload,
    SidecarStageConsumerContractReport, SidecarStageProducerContractDeps,
    SidecarStageProducerContractFuture, SidecarStageProducerContractParams,
    SidecarStageProducerContractPayload, SidecarStageProducerContractReport,
};
use super::mock_fixtures::default_execution_idempotency_key;
use super::mock_fixtures_outputs::build_aligned_output_for_plan_params;

/// Optional field overrides for [`build_sidecar_stage_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SidecarStageRegisteredMemberOverrides {
    /// Optional replacement [`SidecarStageMemberDeclaration`].
    pub declaration: Option<SidecarStageMemberDeclaration>,
}

/// Builds a valid [`SidecarStageRegisteredMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_sidecar_stage_registered_member(
    port: SharedSidecarStagePort,
    overrides: SidecarStageRegisteredMemberOverrides,
) -> SidecarStageRegisteredMember {
    SidecarStageRegisteredMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_sidecar_stage_member_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_sidecar_stage_call_deps`].
#[derive(Clone, Debug, Default)]
pub struct SidecarStageCallDepsOverrides {
    /// Optional replacement registered member map (defaults to empty `BTreeMap::new()`).
    pub members: Option<BTreeMap<SidecarStageIdentifier, SidecarStageRegisteredMember>>,
}

/// Builds a valid [`SidecarStageCallDeps`] defaulting `members` to `BTreeMap::new()`.
#[must_use]
pub fn build_sidecar_stage_call_deps(
    overrides: SidecarStageCallDepsOverrides,
) -> SidecarStageCallDeps {
    SidecarStageCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_sidecar_stage_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarStageCallParamsOverrides {
    /// Optional replacement [`SidecarStageIdentifier`].
    pub identifier: Option<SidecarStageIdentifier>,
    /// Optional replacement [`SidecarStagePlanParams`].
    pub plan_params: Option<SidecarStagePlanParams>,
}

/// Builds a valid [`SidecarStageCallParams`] defaulting to `SidecarStage` and default `WrapPieceGroupKey` plan parameters.
#[must_use]
pub fn build_sidecar_stage_call_params(
    overrides: SidecarStageCallParamsOverrides,
) -> SidecarStageCallParams {
    SidecarStageCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(SidecarStageIdentifier::SidecarStage),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            SidecarStagePlanParams::WrapPieceGroupKey(build_sidecar_wrap_plan_params(
                Default::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_sidecar_stage_call_payload`].
#[derive(Debug, Default)]
pub struct SidecarStageCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`SidecarStageInvocationEnvelope`].
    pub envelope: Option<SidecarStageInvocationEnvelope>,
}

/// Builds a valid [`SidecarStageCallPayload`] defaulting to an execution-scoped idempotency key and `Fresh(WrapPieceGroupKey)` input.
#[must_use]
pub fn build_sidecar_stage_call_payload(
    overrides: SidecarStageCallPayloadOverrides,
) -> SidecarStageCallPayload {
    SidecarStageCallPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(default_execution_idempotency_key),
        envelope: overrides.envelope.unwrap_or_else(|| {
            SidecarStageInvocationEnvelope::Fresh(Box::new(SidecarStageInput::WrapPieceGroupKey(
                build_wrap_piece_group_key_input(Default::default()),
            )))
        }),
    }
}

/// Standalone function mock implementing [`super::CallSidecarStageFn`] with zero extra parameters, returning an operation-aligned `Ok(SidecarStageOutput)`.
pub fn mock_call_sidecar_stage<'a>(
    _deps: &'a SidecarStageCallDeps,
    params: SidecarStageCallParams,
    _payload: SidecarStageCallPayload,
) -> SidecarStageCallFuture<'a> {
    let output = build_aligned_output_for_plan_params(params.plan_params);
    Box::pin(ready(Ok(output)))
}

/// Optional field overrides for [`build_sidecar_stage_call_case`].
#[derive(Debug, Default)]
pub struct SidecarStageCallCaseOverrides {
    /// Optional replacement [`SidecarStageCallParams`].
    pub params: Option<SidecarStageCallParams>,
    /// Optional replacement [`SidecarStageCallPayload`].
    pub payload: Option<SidecarStageCallPayload>,
    /// Optional replacement expected [`SidecarStageOutputForm`].
    pub expected_output_form: Option<SidecarStageOutputForm>,
}

/// Builds a valid [`SidecarStageCallCase`] aligned to default `WrapPieceGroupKey`.
#[must_use]
pub fn build_sidecar_stage_call_case(
    overrides: SidecarStageCallCaseOverrides,
) -> SidecarStageCallCase {
    SidecarStageCallCase {
        params: overrides
            .params
            .unwrap_or_else(|| build_sidecar_stage_call_params(Default::default())),
        payload: overrides
            .payload
            .unwrap_or_else(|| build_sidecar_stage_call_payload(Default::default())),
        expected_output_form: overrides.expected_output_form.unwrap_or_else(|| {
            SidecarStageOutputForm::WrapPieceGroupKey(build_sidecar_wrap_output_form(
                Default::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_sidecar_negative_call_case`].
#[derive(Debug, Default)]
pub struct SidecarNegativeCallCaseOverrides {
    /// Optional replacement [`SidecarConsumerRefusalCategory`].
    pub category: Option<SidecarConsumerRefusalCategory>,
    /// Optional replacement `Option<SidecarValidationPhase>`.
    pub expected_phase: Option<Option<SidecarValidationPhase>>,
    /// Optional replacement [`SidecarStageCallParams`].
    pub params: Option<SidecarStageCallParams>,
    /// Optional replacement [`SidecarStageCallPayload`].
    pub payload: Option<SidecarStageCallPayload>,
    /// Optional replacement expected unconsumed single-use item descriptors.
    pub expected_unconsumed_descriptors: Option<Vec<SidecarUnconsumedItemDescriptor>>,
}

/// Builds a valid [`SidecarNegativeCallCase`] defaulting to `UnacceptedFormDescriptor` with `ResumeByKey`.
#[must_use]
pub fn build_sidecar_negative_call_case(
    overrides: SidecarNegativeCallCaseOverrides,
) -> SidecarNegativeCallCase {
    SidecarNegativeCallCase {
        category: overrides
            .category
            .unwrap_or(SidecarConsumerRefusalCategory::UnacceptedFormDescriptor),
        expected_phase: overrides.expected_phase.unwrap_or(None),
        params: overrides
            .params
            .unwrap_or_else(|| build_sidecar_stage_call_params(Default::default())),
        payload: overrides.payload.unwrap_or_else(|| {
            build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(SidecarStageInvocationEnvelope::ResumeByKey),
            })
        }),
        expected_unconsumed_descriptors: overrides
            .expected_unconsumed_descriptors
            .unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_sidecar_contract_regression_record`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarContractRegressionRecordOverrides {
    /// Optional replacement target [`SidecarStageIdentifier`].
    pub target_member: Option<SidecarStageIdentifier>,
    /// Optional replacement [`SidecarStageOperationKind`].
    pub operation_kind: Option<SidecarStageOperationKind>,
    /// Optional replacement `32`-byte deterministic seed.
    pub case_seed: Option<[u8; 32]>,
    /// Optional replacement zero-based case index.
    pub case_index: Option<u32>,
    /// Optional replacement `Option<SidecarConsumerRefusalCategory>`.
    pub refusal_category: Option<Option<SidecarConsumerRefusalCategory>>,
    /// Optional replacement `Option<SidecarValidationPhase>`.
    pub validation_phase: Option<Option<SidecarValidationPhase>>,
}

/// Builds a valid secret-free [`SidecarContractRegressionRecord`].
#[must_use]
pub fn build_sidecar_contract_regression_record(
    overrides: SidecarContractRegressionRecordOverrides,
) -> SidecarContractRegressionRecord {
    SidecarContractRegressionRecord {
        target_member: overrides
            .target_member
            .unwrap_or(SidecarStageIdentifier::SidecarStage),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(SidecarStageOperationKind::WrapPieceGroupKey),
        case_seed: overrides.case_seed.unwrap_or([0x5A_u8; 32]),
        case_index: overrides.case_index.unwrap_or(0_u32),
        refusal_category: overrides.refusal_category.unwrap_or(None),
        validation_phase: overrides.validation_phase.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_malformed_sidecar_call_case_strategy_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MalformedSidecarCallCaseStrategyParamsOverrides {
    /// Optional replacement [`SidecarConsumerRefusalCategory`].
    pub category: Option<SidecarConsumerRefusalCategory>,
}

/// Builds a valid [`MalformedSidecarCallCaseStrategyParams`] taking handed `declaration` ahead of `overrides`.
#[must_use]
pub fn build_malformed_sidecar_call_case_strategy_params<'a>(
    declaration: &'a SidecarStageMemberDeclaration,
    overrides: MalformedSidecarCallCaseStrategyParamsOverrides,
) -> MalformedSidecarCallCaseStrategyParams<'a> {
    MalformedSidecarCallCaseStrategyParams {
        declaration,
        category: overrides
            .category
            .unwrap_or(SidecarConsumerRefusalCategory::MalformedCanonicalEncoding),
    }
}

/// Optional field overrides for [`build_sidecar_stage_producer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct SidecarStageProducerContractDepsOverrides {
    /// Optional replacement [`SidecarStageCallDeps`].
    pub call_deps: Option<SidecarStageCallDeps>,
}

/// Builds a valid [`SidecarStageProducerContractDeps`].
#[must_use]
pub fn build_sidecar_stage_producer_contract_deps(
    overrides: SidecarStageProducerContractDepsOverrides,
) -> SidecarStageProducerContractDeps {
    SidecarStageProducerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_sidecar_stage_call_deps(Default::default())),
    }
}

/// Optional field overrides for [`build_sidecar_stage_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarStageProducerContractParamsOverrides {
    /// Optional replacement target [`SidecarStageIdentifier`].
    pub target_member: Option<SidecarStageIdentifier>,
    /// Optional replacement non-zero `cases_per_operation`.
    pub cases_per_operation: Option<u32>,
    /// Optional replacement `32`-byte deterministic seed.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds a valid [`SidecarStageProducerContractParams`] defaulting to `cases_per_operation = 2`.
#[must_use]
pub fn build_sidecar_stage_producer_contract_params(
    overrides: SidecarStageProducerContractParamsOverrides,
) -> SidecarStageProducerContractParams {
    SidecarStageProducerContractParams {
        target_member: overrides
            .target_member
            .unwrap_or(SidecarStageIdentifier::SidecarStage),
        cases_per_operation: overrides.cases_per_operation.unwrap_or(2_u32),
        deterministic_seed: overrides.deterministic_seed.unwrap_or([0xA5_u8; 32]),
    }
}

/// Optional field overrides for [`build_sidecar_stage_producer_contract_payload`].
#[derive(Debug, Default)]
pub struct SidecarStageProducerContractPayloadOverrides {
    /// Optional replacement explicit valid cases.
    pub explicit_cases: Option<Vec<SidecarStageCallCase>>,
}

/// Builds a valid [`SidecarStageProducerContractPayload`] defaulting to empty `explicit_cases`.
#[must_use]
pub fn build_sidecar_stage_producer_contract_payload(
    overrides: SidecarStageProducerContractPayloadOverrides,
) -> SidecarStageProducerContractPayload {
    SidecarStageProducerContractPayload {
        explicit_cases: overrides.explicit_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_sidecar_stage_producer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SidecarStageProducerContractReportOverrides {
    /// Optional replacement target [`SidecarStageIdentifier`].
    pub target_member: Option<SidecarStageIdentifier>,
    /// Optional replacement verified operations set.
    pub verified_operations: Option<BTreeSet<SidecarStageOperationKind>>,
    /// Optional replacement `executed_case_count`.
    pub executed_case_count: Option<u32>,
}

/// Builds a valid [`SidecarStageProducerContractReport`].
#[must_use]
pub fn build_sidecar_stage_producer_contract_report(
    overrides: SidecarStageProducerContractReportOverrides,
) -> SidecarStageProducerContractReport {
    SidecarStageProducerContractReport {
        target_member: overrides
            .target_member
            .unwrap_or(SidecarStageIdentifier::SidecarStage),
        verified_operations: overrides
            .verified_operations
            .unwrap_or_else(|| BTreeSet::from(SidecarStageOperationKind::ALL)),
        executed_case_count: overrides.executed_case_count.unwrap_or(8_u32),
    }
}

/// Optional field overrides for [`build_sidecar_stage_consumer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct SidecarStageConsumerContractDepsOverrides {
    /// Optional replacement [`SidecarStageCallDeps`].
    pub call_deps: Option<SidecarStageCallDeps>,
}

/// Builds a valid [`SidecarStageConsumerContractDeps`].
#[must_use]
pub fn build_sidecar_stage_consumer_contract_deps(
    overrides: SidecarStageConsumerContractDepsOverrides,
) -> SidecarStageConsumerContractDeps {
    SidecarStageConsumerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_sidecar_stage_call_deps(Default::default())),
    }
}

/// Optional field overrides for [`build_sidecar_stage_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarStageConsumerContractParamsOverrides {
    /// Optional replacement target [`SidecarStageIdentifier`].
    pub target_member: Option<SidecarStageIdentifier>,
    /// Optional replacement non-zero `cases_per_category`.
    pub cases_per_category: Option<u32>,
    /// Optional replacement `32`-byte deterministic seed.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds a valid [`SidecarStageConsumerContractParams`] defaulting to `cases_per_category = 2`.
#[must_use]
pub fn build_sidecar_stage_consumer_contract_params(
    overrides: SidecarStageConsumerContractParamsOverrides,
) -> SidecarStageConsumerContractParams {
    SidecarStageConsumerContractParams {
        target_member: overrides
            .target_member
            .unwrap_or(SidecarStageIdentifier::SidecarStage),
        cases_per_category: overrides.cases_per_category.unwrap_or(2_u32),
        deterministic_seed: overrides.deterministic_seed.unwrap_or([0x5A_u8; 32]),
    }
}

/// Optional field overrides for [`build_sidecar_stage_consumer_contract_payload`].
#[derive(Debug, Default)]
pub struct SidecarStageConsumerContractPayloadOverrides {
    /// Optional replacement explicit valid cases.
    pub explicit_valid_cases: Option<Vec<SidecarStageCallCase>>,
    /// Optional replacement explicit negative cases.
    pub explicit_negative_cases: Option<Vec<SidecarNegativeCallCase>>,
}

/// Builds a valid [`SidecarStageConsumerContractPayload`] defaulting to empty explicit vectors.
#[must_use]
pub fn build_sidecar_stage_consumer_contract_payload(
    overrides: SidecarStageConsumerContractPayloadOverrides,
) -> SidecarStageConsumerContractPayload {
    SidecarStageConsumerContractPayload {
        explicit_valid_cases: overrides.explicit_valid_cases.unwrap_or_default(),
        explicit_negative_cases: overrides.explicit_negative_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_sidecar_stage_consumer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SidecarStageConsumerContractReportOverrides {
    /// Optional replacement target [`SidecarStageIdentifier`].
    pub target_member: Option<SidecarStageIdentifier>,
    /// Optional replacement verified checks set.
    pub verified_checks: Option<BTreeSet<SidecarConsumerContractCheck>>,
    /// Optional replacement verified refusal categories set.
    pub verified_categories: Option<BTreeSet<SidecarConsumerRefusalCategory>>,
    /// Optional replacement `executed_case_count`.
    pub executed_case_count: Option<u32>,
}

/// Builds a valid [`SidecarStageConsumerContractReport`].
#[must_use]
pub fn build_sidecar_stage_consumer_contract_report(
    overrides: SidecarStageConsumerContractReportOverrides,
) -> SidecarStageConsumerContractReport {
    SidecarStageConsumerContractReport {
        target_member: overrides
            .target_member
            .unwrap_or(SidecarStageIdentifier::SidecarStage),
        verified_checks: overrides.verified_checks.unwrap_or_else(|| {
            BTreeSet::from([
                SidecarConsumerContractCheck::AcceptedFormsSucceed,
                SidecarConsumerContractCheck::UnacceptedDescriptorRefused,
                SidecarConsumerContractCheck::ExactDeclaredBoundsAdmitted,
                SidecarConsumerContractCheck::OutsideDeclaredBoundsRejected,
                SidecarConsumerContractCheck::PreDecapsulationPhaseOrder,
                SidecarConsumerContractCheck::MalformedEncodingValueRefusal,
                SidecarConsumerContractCheck::PreEffectSingleUseRecovery,
            ])
        }),
        verified_categories: overrides.verified_categories.unwrap_or_else(|| {
            BTreeSet::from([
                SidecarConsumerRefusalCategory::UnacceptedFormDescriptor,
                SidecarConsumerRefusalCategory::BoundaryJustOutside,
                SidecarConsumerRefusalCategory::PreDecapsulationHashCardOrRelease,
                SidecarConsumerRefusalCategory::PreDecapsulationGeometryOrCounterBounds,
                SidecarConsumerRefusalCategory::PreDecapsulationLiveSetOrSidecarRoot,
                SidecarConsumerRefusalCategory::PreDecapsulationEntryOrCapsule,
                SidecarConsumerRefusalCategory::MalformedCanonicalEncoding,
            ])
        }),
        executed_case_count: overrides.executed_case_count.unwrap_or(14_u32),
    }
}

/// Standalone function mock implementing [`super::RunSidecarStageProducerContractFn`] with zero extra parameters.
pub fn mock_run_sidecar_stage_producer_contract<'a>(
    _deps: &'a SidecarStageProducerContractDeps,
    params: SidecarStageProducerContractParams,
    _payload: SidecarStageProducerContractPayload,
) -> SidecarStageProducerContractFuture<'a> {
    Box::pin(ready(Ok(build_sidecar_stage_producer_contract_report(
        SidecarStageProducerContractReportOverrides {
            target_member: Some(params.target_member),
            verified_operations: None,
            executed_case_count: Some(params.cases_per_operation),
        },
    ))))
}

/// Standalone function mock implementing [`super::RunSidecarStageConsumerContractFn`] with zero extra parameters.
pub fn mock_run_sidecar_stage_consumer_contract<'a>(
    _deps: &'a SidecarStageConsumerContractDeps,
    params: SidecarStageConsumerContractParams,
    _payload: SidecarStageConsumerContractPayload,
) -> SidecarStageConsumerContractFuture<'a> {
    Box::pin(ready(Ok(build_sidecar_stage_consumer_contract_report(
        SidecarStageConsumerContractReportOverrides {
            target_member: Some(params.target_member),
            verified_checks: None,
            verified_categories: None,
            executed_case_count: Some(params.cases_per_category),
        },
    ))))
}
