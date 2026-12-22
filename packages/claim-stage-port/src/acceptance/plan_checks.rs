//! Plan, finality-ordering, collaborator-parity, slot-integrity, shared `Intent`, and shared `EscrowHashCard` validation for [`super::admit_claim_stage_composition`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    ClaimStageInnerCapability, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageMemberDeclaration, ClaimStageOperation, IssuanceHandoverPolicy,
};

use super::interface::{ClaimStageAcceptancePlanParams, ClaimStageInputForms};
use super::interface_error::ClaimStageCompositionRefusal;

#[derive(Clone, Copy)]
pub(super) struct ValidatedSharedContext {
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) plaintext_disclosure: PlaintextRootDisclosureMode,
}

const fn is_required_capability(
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

fn required_input_slots(
    operation: ClaimStageOperation,
    handover_policy: IssuanceHandoverPolicy,
) -> BTreeSet<ClaimStageInputSlot> {
    match operation {
        ClaimStageOperation::ClaimEscrow => {
            let mut slots = BTreeSet::from([
                ClaimStageInputSlot::Voucher,
                ClaimStageInputSlot::Intent,
                ClaimStageInputSlot::ClaimantParameterSet,
                ClaimStageInputSlot::ClaimantPqAnchor,
                ClaimStageInputSlot::VerifierKey,
                ClaimStageInputSlot::EscrowHashCard,
            ]);
            match handover_policy {
                IssuanceHandoverPolicy::None => {}
                IssuanceHandoverPolicy::EncryptedWithCompatibilityProof => {
                    slots.insert(ClaimStageInputSlot::HandoverSecret);
                    slots.insert(ClaimStageInputSlot::HandoverProof);
                }
            }
            slots
        }
        ClaimStageOperation::AddSidecar => BTreeSet::from([
            ClaimStageInputSlot::Intent,
            ClaimStageInputSlot::EscrowHashCard,
            ClaimStageInputSlot::SidecarBundle,
        ]),
        ClaimStageOperation::PublishSuccessor => BTreeSet::from([
            ClaimStageInputSlot::Intent,
            ClaimStageInputSlot::EscrowHashCard,
            ClaimStageInputSlot::SidecarBundle,
            ClaimStageInputSlot::SuccessorDeployment,
        ]),
        ClaimStageOperation::ReplaceCredential => BTreeSet::from([
            ClaimStageInputSlot::Intent,
            ClaimStageInputSlot::EscrowHashCard,
            ClaimStageInputSlot::ClaimantParameterSet,
            ClaimStageInputSlot::ReplacementDelivery,
        ]),
        ClaimStageOperation::RetireParameterSet => BTreeSet::from([
            ClaimStageInputSlot::Intent,
            ClaimStageInputSlot::EscrowHashCard,
        ]),
    }
}

pub(super) fn validate_plan_and_collaborators(
    declaration: &ClaimStageMemberDeclaration,
    plan_params: &ClaimStageAcceptancePlanParams,
) -> Result<(), ClaimStageCompositionRefusal> {
    let plan = &plan_params.plan_parameters;
    let operation = plan.operation();
    if declaration.operation() != operation {
        return Err(ClaimStageCompositionRefusal::OperationMismatch {
            declaration_operation: declaration.operation(),
            plan_operation: operation,
        });
    }

    let finality_mode = plan.finality_mode();
    if !declaration
        .admitted_finality_modes()
        .contains(&finality_mode)
    {
        return Err(ClaimStageCompositionRefusal::FinalityModeNotAdmitted {
            operation,
            finality_mode,
        });
    }

    let crash_repetition_policy = plan.crash_repetition_policy();
    if !declaration
        .admitted_crash_repetition_policies()
        .contains(&crash_repetition_policy)
    {
        return Err(
            ClaimStageCompositionRefusal::CrashRepetitionPolicyNotAdmitted {
                operation,
                crash_repetition_policy,
            },
        );
    }

    let ordering = plan_params.finality_ordering;
    if finality_mode.requires_strictly_downstream_of_refusal_stages()
        && ordering.has_downstream_or_concurrent_refusal_capable_stage
    {
        return Err(
            ClaimStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
                operation,
                finality_mode,
            },
        );
    }

    if declaration.can_raise_post_admission_refusal()
        && ordering.has_non_compensable_upstream_or_concurrent_irreversible_stage
    {
        return Err(
            ClaimStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage { operation },
        );
    }

    if finality_mode.requires_finalizer_and_compensation() {
        if !ordering.finalizer_wired_in_plan || !ordering.compensation_wired_in_plan {
            return Err(
                ClaimStageCompositionRefusal::CompensableWiringMissingInPlan {
                    operation,
                    finalizer_wired: ordering.finalizer_wired_in_plan,
                    compensation_wired: ordering.compensation_wired_in_plan,
                },
            );
        }
    } else if ordering.finalizer_wired_in_plan || ordering.compensation_wired_in_plan {
        return Err(
            ClaimStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage {
                operation,
                finality_mode,
            },
        );
    }

    if plan_params.wired_inner_capabilities != *declaration.inner_capabilities() {
        let missing_capabilities = declaration
            .inner_capabilities()
            .difference(&plan_params.wired_inner_capabilities)
            .copied()
            .collect();
        let unexpected_capabilities = plan_params
            .wired_inner_capabilities
            .difference(declaration.inner_capabilities())
            .copied()
            .collect();
        return Err(ClaimStageCompositionRefusal::CollaboratorSetMismatch {
            missing_capabilities,
            unexpected_capabilities,
        });
    }

    let handover_policy = plan.issuance_handover_policy();
    for capability in ClaimStageInnerCapability::ALL {
        if is_required_capability(operation, handover_policy, capability)
            && !declaration.inner_capabilities().contains(&capability)
        {
            return Err(
                ClaimStageCompositionRefusal::RequiredInnerCapabilityMissing {
                    operation,
                    capability,
                },
            );
        }
    }

    if handover_policy == IssuanceHandoverPolicy::EncryptedWithCompatibilityProof
        && !declaration
            .accepted_input_forms()
            .contains_key(&ClaimStageInputSlot::HandoverSecret)
    {
        return Err(ClaimStageCompositionRefusal::HandoverNotDeclaredOnMember {
            member_id: declaration.member_id(),
        });
    }

    if plan.caip2_namespace() == Caip2ChainNamespace::Eip155
        && plan_params.release_form != ReleaseCompatibilitySetFormDescriptor::DualStage
    {
        return Err(
            ClaimStageCompositionRefusal::ReleaseFormDisallowsChainNamespace {
                release_form: plan_params.release_form,
                caip2_namespace: Caip2ChainNamespace::Eip155,
            },
        );
    }

    match (operation, plan_params.declared_sidecar_count) {
        (ClaimStageOperation::PublishSuccessor, None) => {
            return Err(ClaimStageCompositionRefusal::MissingSuccessorSidecarCount {
                expected_live_set_count: plan.live_parameter_set_count(),
            });
        }
        (ClaimStageOperation::PublishSuccessor, Some(actual_sidecar_count))
            if actual_sidecar_count != plan.live_parameter_set_count() =>
        {
            return Err(
                ClaimStageCompositionRefusal::SuccessorSidecarCountMismatch {
                    expected_live_set_count: plan.live_parameter_set_count(),
                    actual_sidecar_count,
                },
            );
        }
        (ClaimStageOperation::PublishSuccessor, Some(_)) => {}
        (
            ClaimStageOperation::ClaimEscrow
            | ClaimStageOperation::AddSidecar
            | ClaimStageOperation::ReplaceCredential
            | ClaimStageOperation::RetireParameterSet,
            Some(actual_sidecar_count),
        ) => {
            return Err(
                ClaimStageCompositionRefusal::UnexpectedSuccessorSidecarCount {
                    operation,
                    actual_sidecar_count,
                },
            );
        }
        (
            ClaimStageOperation::ClaimEscrow
            | ClaimStageOperation::AddSidecar
            | ClaimStageOperation::ReplaceCredential
            | ClaimStageOperation::RetireParameterSet,
            None,
        ) => {}
    }

    Ok(())
}

pub(super) fn validate_slot_integrity_and_shared_slots(
    plan_params: &ClaimStageAcceptancePlanParams,
    input_forms: &ClaimStageInputForms,
) -> Result<ValidatedSharedContext, ClaimStageCompositionRefusal> {
    for (&map_slot, descriptor) in &input_forms.slots {
        let descriptor_slot = descriptor.input_slot();
        if descriptor_slot != map_slot {
            return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
                map_slot,
                descriptor_slot,
            });
        }
    }

    let operation = plan_params.plan_parameters.operation();
    let handover_policy = plan_params.plan_parameters.issuance_handover_policy();
    let required = required_input_slots(operation, handover_policy);

    for &slot in &required {
        if !input_forms.slots.contains_key(&slot) {
            return Err(ClaimStageCompositionRefusal::MissingRequiredInputSlot { operation, slot });
        }
    }

    for &slot in input_forms.slots.keys() {
        if !required.contains(&slot) {
            return Err(ClaimStageCompositionRefusal::UnexpectedInputSlot { operation, slot });
        }
    }

    let plan_namespace = plan_params.plan_parameters.caip2_namespace();
    validate_intent_slot(operation, plan_namespace, input_forms)?;
    validate_escrow_hash_card_slot(operation, plan_namespace, plan_params, input_forms)
}

fn validate_intent_slot(
    operation: ClaimStageOperation,
    plan_namespace: Caip2ChainNamespace,
    input_forms: &ClaimStageInputForms,
) -> Result<(), ClaimStageCompositionRefusal> {
    let descriptor = input_forms.slots.get(&ClaimStageInputSlot::Intent).ok_or(
        ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: ClaimStageInputSlot::Intent,
        },
    )?;
    let ClaimStageInputFormDescriptor::Intent {
        intent_form,
        caip2_namespace,
        action_kind,
        replay_mode,
        single_use_material_kind,
    } = *descriptor
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::Intent,
            descriptor_slot: descriptor.input_slot(),
        });
    };

    if replay_mode != ReplayKeyingModeIdentifier::IntentCounter {
        return Err(ClaimStageCompositionRefusal::InvalidReplayKeyingMode {
            slot: ClaimStageInputSlot::Intent,
            expected_mode: ReplayKeyingModeIdentifier::IntentCounter,
            actual_mode: replay_mode,
        });
    }

    if single_use_material_kind != PublicSingleUseMaterialKind::SignedIntent {
        return Err(ClaimStageCompositionRefusal::InvalidSingleUseMaterialKind {
            slot: ClaimStageInputSlot::Intent,
            expected_kind: PublicSingleUseMaterialKind::SignedIntent,
            actual_kind: single_use_material_kind,
        });
    }

    if caip2_namespace != plan_namespace {
        return Err(ClaimStageCompositionRefusal::IntentChainNamespaceMismatch {
            expected_namespace: plan_namespace,
            intent_form,
            actual_namespace: caip2_namespace,
        });
    }

    if intent_form.caip2_namespace() != plan_namespace {
        return Err(ClaimStageCompositionRefusal::IntentChainNamespaceMismatch {
            expected_namespace: plan_namespace,
            intent_form,
            actual_namespace: intent_form.caip2_namespace(),
        });
    }

    let expected_action = operation.primary_intent_action();
    if action_kind != expected_action {
        return Err(ClaimStageCompositionRefusal::IntentActionMismatch {
            operation,
            expected_action,
            actual_action: action_kind,
        });
    }

    Ok(())
}

fn validate_escrow_hash_card_slot(
    operation: ClaimStageOperation,
    plan_namespace: Caip2ChainNamespace,
    plan_params: &ClaimStageAcceptancePlanParams,
    input_forms: &ClaimStageInputForms,
) -> Result<ValidatedSharedContext, ClaimStageCompositionRefusal> {
    let descriptor = input_forms
        .slots
        .get(&ClaimStageInputSlot::EscrowHashCard)
        .ok_or(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: ClaimStageInputSlot::EscrowHashCard,
        })?;
    let ClaimStageInputFormDescriptor::EscrowHashCard {
        hash_card_form,
        statement_form,
        chain_forms,
        authority_posture,
        geometry_form: _,
        plaintext_disclosure,
    } = *descriptor
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::EscrowHashCard,
            descriptor_slot: descriptor.input_slot(),
        });
    };

    if hash_card_form.authority_posture() != authority_posture {
        return Err(
            ClaimStageCompositionRefusal::EscrowHashCardPostureMismatch {
                hash_card_form,
                actual_posture: authority_posture,
            },
        );
    }

    if !hash_card_form.admits_disclosure_mode(plaintext_disclosure) {
        return Err(
            ClaimStageCompositionRefusal::EscrowHashCardDisclosureDisallowed {
                hash_card_form,
                disclosure_mode: plaintext_disclosure,
            },
        );
    }

    if operation == ClaimStageOperation::ClaimEscrow
        && authority_posture != DeploymentAuthorityPosture::FirstFinderEscrow
    {
        return Err(
            ClaimStageCompositionRefusal::ClaimEscrowRequiresFirstFinderEscrowCard {
                actual_posture: authority_posture,
            },
        );
    }

    let expected_chain_forms = match plan_namespace {
        Caip2ChainNamespace::Eip155 => SuiteChainFormsIdentifier::Evm,
        Caip2ChainNamespace::ChainPq => SuiteChainFormsIdentifier::ChainPq,
    };
    if chain_forms != expected_chain_forms {
        return Err(ClaimStageCompositionRefusal::EscrowHashCardChainMismatch {
            plan_namespace,
            expected_chain_forms,
            actual_chain_forms: chain_forms,
        });
    }

    if !plan_params
        .release_form
        .admits_statement_form(statement_form)
    {
        return Err(
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: plan_params.release_form,
                statement_form,
            },
        );
    }

    if chain_forms == SuiteChainFormsIdentifier::ChainPq
        && statement_form == CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    {
        return Err(
            ClaimStageCompositionRefusal::ChainFormsDisallowsStatementForm {
                chain_forms,
                statement_form,
            },
        );
    }

    if plaintext_disclosure != PlaintextRootDisclosureMode::Public
        && (chain_forms != SuiteChainFormsIdentifier::ChainPq
            || !statement_form.uses_lattice_algebra())
    {
        return Err(
            ClaimStageCompositionRefusal::EscrowHashCardDisclosureDisallowed {
                hash_card_form,
                disclosure_mode: plaintext_disclosure,
            },
        );
    }

    Ok(ValidatedSharedContext {
        chain_forms,
        plaintext_disclosure,
    })
}
