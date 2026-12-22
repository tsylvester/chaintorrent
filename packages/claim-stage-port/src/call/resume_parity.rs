//! `ResumeByKey` plan-to-declaration parity validation for [`super::call_claim_stage`].

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::acceptance::ClaimStageAcceptancePlanParams;
use crate::declaration::{
    ClaimStageInnerCapability, ClaimStageInputSlot, ClaimStageMemberDeclaration,
    ClaimStageOperation, IssuanceHandoverPolicy,
};

const fn is_mandatory_inner_capability(
    operation: ClaimStageOperation,
    handover_policy: IssuanceHandoverPolicy,
    capability: ClaimStageInnerCapability,
) -> bool {
    match capability {
        ClaimStageInnerCapability::ChainLedger
        | ClaimStageInnerCapability::IntentSubmission
        | ClaimStageInnerCapability::IdempotencyStore => true,
        ClaimStageInnerCapability::ClaimVerifier => {
            matches!(operation, ClaimStageOperation::ClaimEscrow)
        }
        ClaimStageInnerCapability::SidecarGate => matches!(
            operation,
            ClaimStageOperation::AddSidecar | ClaimStageOperation::PublishSuccessor
        ),
        ClaimStageInnerCapability::DeliveryProver => match operation {
            ClaimStageOperation::ReplaceCredential => true,
            ClaimStageOperation::ClaimEscrow => matches!(
                handover_policy,
                IssuanceHandoverPolicy::EncryptedWithCompatibilityProof
            ),
            ClaimStageOperation::AddSidecar
            | ClaimStageOperation::PublishSuccessor
            | ClaimStageOperation::RetireParameterSet => false,
        },
    }
}

pub(super) fn validate_resume_plan_parity(
    declaration: &ClaimStageMemberDeclaration,
    acceptance_plan_params: &ClaimStageAcceptancePlanParams,
) -> Result<(), ClaimStageInputSlot> {
    let plan = &acceptance_plan_params.plan_parameters;
    let operation = plan.operation();
    if declaration.operation() != operation {
        return Err(ClaimStageInputSlot::Intent);
    }

    let finality_mode = plan.finality_mode();
    if !declaration
        .admitted_finality_modes()
        .contains(&finality_mode)
    {
        return Err(ClaimStageInputSlot::Intent);
    }

    if !declaration
        .admitted_crash_repetition_policies()
        .contains(&plan.crash_repetition_policy())
    {
        return Err(ClaimStageInputSlot::Intent);
    }

    let ordering = acceptance_plan_params.finality_ordering;
    if finality_mode.requires_strictly_downstream_of_refusal_stages()
        && ordering.has_downstream_or_concurrent_refusal_capable_stage
    {
        return Err(ClaimStageInputSlot::Intent);
    }

    if declaration.can_raise_post_admission_refusal()
        && ordering.has_non_compensable_upstream_or_concurrent_irreversible_stage
    {
        return Err(ClaimStageInputSlot::Intent);
    }

    if finality_mode.requires_finalizer_and_compensation() {
        if !ordering.finalizer_wired_in_plan || !ordering.compensation_wired_in_plan {
            return Err(ClaimStageInputSlot::Intent);
        }
    } else if ordering.finalizer_wired_in_plan || ordering.compensation_wired_in_plan {
        return Err(ClaimStageInputSlot::Intent);
    }

    if acceptance_plan_params.wired_inner_capabilities != *declaration.inner_capabilities() {
        return Err(ClaimStageInputSlot::Intent);
    }

    let handover_policy = plan.issuance_handover_policy();
    for capability in ClaimStageInnerCapability::ALL {
        if is_mandatory_inner_capability(operation, handover_policy, capability)
            && !declaration.inner_capabilities().contains(&capability)
        {
            return Err(ClaimStageInputSlot::Intent);
        }
    }

    if handover_policy == IssuanceHandoverPolicy::EncryptedWithCompatibilityProof
        && !declaration
            .accepted_input_forms()
            .contains_key(&ClaimStageInputSlot::HandoverSecret)
    {
        return Err(ClaimStageInputSlot::HandoverSecret);
    }

    if plan.caip2_namespace() == Caip2ChainNamespace::Eip155
        && acceptance_plan_params.release_form != ReleaseCompatibilitySetFormDescriptor::DualStage
    {
        return Err(ClaimStageInputSlot::Intent);
    }

    match operation {
        ClaimStageOperation::PublishSuccessor => {
            if acceptance_plan_params.declared_sidecar_count
                != Some(plan.live_parameter_set_count())
            {
                return Err(ClaimStageInputSlot::SidecarBundle);
            }
        }
        ClaimStageOperation::ClaimEscrow
        | ClaimStageOperation::AddSidecar
        | ClaimStageOperation::ReplaceCredential
        | ClaimStageOperation::RetireParameterSet => {
            if acceptance_plan_params.declared_sidecar_count.is_some() {
                return Err(ClaimStageInputSlot::SidecarBundle);
            }
        }
    }

    Ok(())
}
