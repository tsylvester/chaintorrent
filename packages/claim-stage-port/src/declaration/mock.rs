//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for [`super`] (zero `port_substitute` and zero builders on parameterless closed-set enums).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::interface::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageFinalityMode,
    ClaimStageIdentifier, ClaimStageInheritedProperty, ClaimStageInnerCapability,
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageMemberDeclaration,
    ClaimStageMemberDeclarationConstructorParams, ClaimStageOperation,
    ClaimStageOutputFormDescriptor, ClaimStageOutputInheritance, ClaimStageOutputSlot,
    ClaimStagePlanParameters, ClaimStagePlanParametersConstructorParams,
    EscrowClaimOperationDeclarationParams, FirstFinderDependencyPolicy, IssuanceHandoverPolicy,
    MAX_CLAIM_SET_RECORD_COUNT, MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
    MIN_LIVE_PARAMETER_SETS_AT_CLAIM, ParameterSetLifecycleAction, SidecarMutationPolicy,
    VerifierKeyStatusPolicy,
};

/// Optional field overrides for [`build_claim_stage_output_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimStageOutputInheritanceOverrides {
    /// Optional replacement emitted output slot.
    pub output_slot: Option<ClaimStageOutputSlot>,
    /// Optional replacement source input slot.
    pub source_input_slot: Option<ClaimStageInputSlot>,
    /// Optional replacement preserved protocol property.
    pub preserved_property: Option<ClaimStageInheritedProperty>,
}

/// Builds a valid [`ClaimStageOutputInheritance`] linking `Voucher` to `AuthorityReceipt` via `ChainAndPrincipalForm`.
#[must_use]
pub fn build_claim_stage_output_inheritance(
    overrides: ClaimStageOutputInheritanceOverrides,
) -> ClaimStageOutputInheritance {
    ClaimStageOutputInheritance {
        output_slot: overrides
            .output_slot
            .unwrap_or(ClaimStageOutputSlot::AuthorityReceipt),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(ClaimStageInputSlot::Voucher),
        preserved_property: overrides
            .preserved_property
            .unwrap_or(ClaimStageInheritedProperty::ChainAndPrincipalForm),
    }
}

/// Optional field overrides for [`build_claim_stage_plan_parameters_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimStagePlanParametersConstructorParamsOverrides {
    /// Optional replacement claim-stage operation.
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<ClaimStageFinalityMode>,
    /// Optional replacement crash-repetition recovery policy.
    pub crash_repetition_policy: Option<ClaimStageCrashRepetitionPolicy>,
    /// Optional replacement First-Finder dependency policy.
    pub first_finder_dependency: Option<FirstFinderDependencyPolicy>,
    /// Optional replacement optional escrow issuance-secret handover policy.
    pub issuance_handover_policy: Option<IssuanceHandoverPolicy>,
    /// Optional replacement verifier key status policy.
    pub verifier_key_status_policy: Option<VerifierKeyStatusPolicy>,
    /// Optional replacement sidecar mutation policy.
    pub sidecar_mutation_policy: Option<SidecarMutationPolicy>,
    /// Optional replacement parameter-set lifecycle action.
    pub parameter_set_lifecycle_action: Option<ParameterSetLifecycleAction>,
    /// Optional replacement `CAIP-2` chain namespace.
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement claim-set batch record ceiling.
    pub max_claim_set_records: Option<u32>,
    /// Optional replacement simultaneous live parameter-set count.
    pub live_parameter_set_count: Option<u16>,
    /// Optional replacement voucher validity window ceiling in seconds.
    pub max_voucher_validity_window_seconds: Option<u64>,
    /// Optional replacement non-`SagaRun` durable execution idempotency scope.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement additive outcome-record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Optional field overrides for [`build_claim_stage_plan_parameters`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimStagePlanParametersOverrides {
    /// Optional replacement claim-stage operation.
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<ClaimStageFinalityMode>,
    /// Optional replacement crash-repetition recovery policy.
    pub crash_repetition_policy: Option<ClaimStageCrashRepetitionPolicy>,
    /// Optional replacement First-Finder dependency policy.
    pub first_finder_dependency: Option<FirstFinderDependencyPolicy>,
    /// Optional replacement optional escrow issuance-secret handover policy.
    pub issuance_handover_policy: Option<IssuanceHandoverPolicy>,
    /// Optional replacement verifier key status policy.
    pub verifier_key_status_policy: Option<VerifierKeyStatusPolicy>,
    /// Optional replacement sidecar mutation policy.
    pub sidecar_mutation_policy: Option<SidecarMutationPolicy>,
    /// Optional replacement parameter-set lifecycle action.
    pub parameter_set_lifecycle_action: Option<ParameterSetLifecycleAction>,
    /// Optional replacement `CAIP-2` chain namespace.
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement claim-set batch record ceiling.
    pub max_claim_set_records: Option<u32>,
    /// Optional replacement simultaneous live parameter-set count.
    pub live_parameter_set_count: Option<u16>,
    /// Optional replacement voucher validity window ceiling in seconds.
    pub max_voucher_validity_window_seconds: Option<u64>,
    /// Optional replacement non-`SagaRun` durable execution idempotency scope.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement additive outcome-record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Builds valid [`ClaimStagePlanParametersConstructorParams`] defaulting to `ClaimEscrow` on `ChainPq` under `Compensable` finality.
#[must_use]
pub fn build_claim_stage_plan_parameters_constructor_params(
    overrides: ClaimStagePlanParametersConstructorParamsOverrides,
) -> ClaimStagePlanParametersConstructorParams {
    ClaimStagePlanParametersConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(ClaimStageOperation::ClaimEscrow),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(ClaimStageFinalityMode::Compensable),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay),
        first_finder_dependency: overrides
            .first_finder_dependency
            .unwrap_or(FirstFinderDependencyPolicy::Independent),
        issuance_handover_policy: overrides
            .issuance_handover_policy
            .unwrap_or(IssuanceHandoverPolicy::None),
        verifier_key_status_policy: overrides
            .verifier_key_status_policy
            .unwrap_or(VerifierKeyStatusPolicy::ActiveWithinWindow),
        sidecar_mutation_policy: overrides
            .sidecar_mutation_policy
            .unwrap_or(SidecarMutationPolicy::Unchanged),
        parameter_set_lifecycle_action: overrides
            .parameter_set_lifecycle_action
            .unwrap_or(ParameterSetLifecycleAction::RegisterAndMarkLive),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::ChainPq),
        max_claim_set_records: overrides
            .max_claim_set_records
            .unwrap_or(MAX_CLAIM_SET_RECORD_COUNT),
        live_parameter_set_count: overrides
            .live_parameter_set_count
            .unwrap_or(MIN_LIVE_PARAMETER_SETS_AT_CLAIM),
        max_voucher_validity_window_seconds: overrides
            .max_voucher_validity_window_seconds
            .unwrap_or(MAX_VOUCHER_VALIDITY_WINDOW_SECONDS),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
    }
}

/// Builds a real validated [`ClaimStagePlanParameters`] via [`ClaimStagePlanParameters::try_new`].
#[must_use]
pub fn build_claim_stage_plan_parameters(
    overrides: ClaimStagePlanParametersOverrides,
) -> ClaimStagePlanParameters {
    ClaimStagePlanParameters::try_new(build_claim_stage_plan_parameters_constructor_params(
        ClaimStagePlanParametersConstructorParamsOverrides {
            operation: overrides.operation,
            finality_mode: overrides.finality_mode,
            crash_repetition_policy: overrides.crash_repetition_policy,
            first_finder_dependency: overrides.first_finder_dependency,
            issuance_handover_policy: overrides.issuance_handover_policy,
            verifier_key_status_policy: overrides.verifier_key_status_policy,
            sidecar_mutation_policy: overrides.sidecar_mutation_policy,
            parameter_set_lifecycle_action: overrides.parameter_set_lifecycle_action,
            caip2_namespace: overrides.caip2_namespace,
            max_claim_set_records: overrides.max_claim_set_records,
            live_parameter_set_count: overrides.live_parameter_set_count,
            max_voucher_validity_window_seconds: overrides.max_voucher_validity_window_seconds,
            execution_scope: overrides.execution_scope,
            outcome_record_version: overrides.outcome_record_version,
        },
    ))
    .expect("built ClaimStagePlanParametersConstructorParams satisfy all plan invariants")
}

/// Optional field overrides for [`build_escrow_claim_operation_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EscrowClaimOperationDeclarationParamsOverrides {
    /// Optional replacement claim-stage operation.
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement `CAIP-2` chain namespace.
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<ClaimStageFinalityMode>,
}

/// Builds valid [`EscrowClaimOperationDeclarationParams`] defaulting to `(ClaimEscrow, ChainPq, Compensable)`.
#[must_use]
pub fn build_escrow_claim_operation_declaration_params(
    overrides: EscrowClaimOperationDeclarationParamsOverrides,
) -> EscrowClaimOperationDeclarationParams {
    EscrowClaimOperationDeclarationParams {
        operation: overrides
            .operation
            .unwrap_or(ClaimStageOperation::ClaimEscrow),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::ChainPq),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(ClaimStageFinalityMode::Compensable),
    }
}

/// Optional field overrides for [`build_claim_stage_member_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement family member identifier.
    pub member_id: Option<ClaimStageIdentifier>,
    /// Optional replacement claim-stage operation.
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement accepted input-slot form map.
    pub accepted_input_forms:
        Option<BTreeMap<ClaimStageInputSlot, BTreeSet<ClaimStageInputFormDescriptor>>>,
    /// Optional replacement emitted output-slot form map.
    pub emitted_output_forms:
        Option<BTreeMap<ClaimStageOutputSlot, BTreeSet<ClaimStageOutputFormDescriptor>>>,
    /// Optional replacement output-inheritance set.
    pub output_inheritances: Option<BTreeSet<ClaimStageOutputInheritance>>,
    /// Optional replacement mandatory cross-slot relations set.
    pub required_relations: Option<BTreeSet<ClaimStageCrossSlotRelation>>,
    /// Optional replacement inner capability roles set.
    pub inner_capabilities: Option<BTreeSet<ClaimStageInnerCapability>>,
    /// Optional replacement admitted finality modes set.
    pub admitted_finality_modes: Option<BTreeSet<ClaimStageFinalityMode>>,
    /// Optional replacement admitted crash-repetition policies set.
    pub admitted_crash_repetition_policies: Option<BTreeSet<ClaimStageCrashRepetitionPolicy>>,
    /// Optional replacement irreversible write-stage flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement post-effect refusal flag.
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Optional field overrides for [`build_claim_stage_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageMemberDeclarationOverrides {
    /// Optional replacement family member identifier.
    pub member_id: Option<ClaimStageIdentifier>,
    /// Optional replacement claim-stage operation.
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement accepted input-slot form map.
    pub accepted_input_forms:
        Option<BTreeMap<ClaimStageInputSlot, BTreeSet<ClaimStageInputFormDescriptor>>>,
    /// Optional replacement emitted output-slot form map.
    pub emitted_output_forms:
        Option<BTreeMap<ClaimStageOutputSlot, BTreeSet<ClaimStageOutputFormDescriptor>>>,
    /// Optional replacement output-inheritance set.
    pub output_inheritances: Option<BTreeSet<ClaimStageOutputInheritance>>,
    /// Optional replacement mandatory cross-slot relations set.
    pub required_relations: Option<BTreeSet<ClaimStageCrossSlotRelation>>,
    /// Optional replacement inner capability roles set.
    pub inner_capabilities: Option<BTreeSet<ClaimStageInnerCapability>>,
    /// Optional replacement admitted finality modes set.
    pub admitted_finality_modes: Option<BTreeSet<ClaimStageFinalityMode>>,
    /// Optional replacement admitted crash-repetition policies set.
    pub admitted_crash_repetition_policies: Option<BTreeSet<ClaimStageCrashRepetitionPolicy>>,
    /// Optional replacement irreversible write-stage flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement post-effect refusal flag.
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Builds valid [`ClaimStageMemberDeclarationConstructorParams`] seeded from [`ClaimStageMemberDeclaration::escrow_claim_for_operation`].
#[must_use]
pub fn build_claim_stage_member_declaration_constructor_params(
    overrides: ClaimStageMemberDeclarationConstructorParamsOverrides,
) -> ClaimStageMemberDeclarationConstructorParams {
    let seed_operation = overrides
        .operation
        .unwrap_or(ClaimStageOperation::ClaimEscrow);
    let canonical = ClaimStageMemberDeclaration::escrow_claim_for_operation(
        build_escrow_claim_operation_declaration_params(
            EscrowClaimOperationDeclarationParamsOverrides {
                operation: Some(seed_operation),
                ..Default::default()
            },
        ),
    )
    .expect("canonical EscrowClaim declaration satisfies all member invariants");

    ClaimStageMemberDeclarationConstructorParams {
        member_id: overrides.member_id.unwrap_or_else(|| canonical.member_id()),
        operation: seed_operation,
        accepted_input_forms: overrides
            .accepted_input_forms
            .unwrap_or_else(|| canonical.accepted_input_forms().clone()),
        emitted_output_forms: overrides
            .emitted_output_forms
            .unwrap_or_else(|| canonical.emitted_output_forms().clone()),
        output_inheritances: overrides
            .output_inheritances
            .unwrap_or_else(|| canonical.output_inheritances().clone()),
        required_relations: overrides
            .required_relations
            .unwrap_or_else(|| canonical.required_relations().clone()),
        inner_capabilities: overrides
            .inner_capabilities
            .unwrap_or_else(|| canonical.inner_capabilities().clone()),
        admitted_finality_modes: overrides
            .admitted_finality_modes
            .unwrap_or_else(|| canonical.admitted_finality_modes().clone()),
        admitted_crash_repetition_policies: overrides
            .admitted_crash_repetition_policies
            .unwrap_or_else(|| canonical.admitted_crash_repetition_policies().clone()),
        performs_irreversible_effect: overrides
            .performs_irreversible_effect
            .unwrap_or_else(|| canonical.performs_irreversible_effect()),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or_else(|| canonical.can_raise_post_admission_refusal()),
        refusal_can_follow_own_effect: overrides
            .refusal_can_follow_own_effect
            .unwrap_or_else(|| canonical.refusal_can_follow_own_effect()),
    }
}

/// Builds a real validated [`ClaimStageMemberDeclaration`] via [`ClaimStageMemberDeclaration::try_new`].
#[must_use]
pub fn build_claim_stage_member_declaration(
    overrides: ClaimStageMemberDeclarationOverrides,
) -> ClaimStageMemberDeclaration {
    ClaimStageMemberDeclaration::try_new(build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            member_id: overrides.member_id,
            operation: overrides.operation,
            accepted_input_forms: overrides.accepted_input_forms,
            emitted_output_forms: overrides.emitted_output_forms,
            output_inheritances: overrides.output_inheritances,
            required_relations: overrides.required_relations,
            inner_capabilities: overrides.inner_capabilities,
            admitted_finality_modes: overrides.admitted_finality_modes,
            admitted_crash_repetition_policies: overrides.admitted_crash_repetition_policies,
            performs_irreversible_effect: overrides.performs_irreversible_effect,
            can_raise_post_admission_refusal: overrides.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect,
        },
    ))
    .expect("built ClaimStageMemberDeclarationConstructorParams satisfy member invariants")
}
