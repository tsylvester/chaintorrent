//! Private member, collaborator, release-compatibility, verifier-form, delivery-only ownership, and finality-ordering checks for [`super`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};

use crate::declaration::{
    DeliveryStageFinalityDeclaration, DeliveryStageFormDescriptor, DeliveryStageMemberDeclaration,
};

use super::interface::DeliveryStagePlanParams;
use super::interface_error::DeliveryStageCompositionRefusal;

pub(super) fn validate_member_release_verifier_and_finality(
    declaration: &DeliveryStageMemberDeclaration,
    params: &DeliveryStagePlanParams,
) -> Result<DeliveryStageFinalityDeclaration, DeliveryStageCompositionRefusal> {
    if !declaration.accepts_form(params.selected_form) {
        return Err(DeliveryStageCompositionRefusal::UnacceptedDeliveryForm {
            member_id: declaration.member_id(),
            form: params.selected_form,
        });
    }
    if params.wired_inner_family_roles != *declaration.inner_family_roles() {
        return Err(DeliveryStageCompositionRefusal::CollaboratorSetMismatch {
            declared_roles: declaration.inner_family_roles().clone(),
            wired_roles: params.wired_inner_family_roles.clone(),
        });
    }
    if !declaration
        .admitted_release_forms()
        .contains(&params.release_form)
    {
        return Err(DeliveryStageCompositionRefusal::ReleaseFormNotAdmitted {
            release_form: params.release_form,
        });
    }
    let expected_capability = match params.selected_form {
        DeliveryStageFormDescriptor::Mint(f) => f.statement_form().capability_choice(),
        DeliveryStageFormDescriptor::ResaleTransfer(f) => f.statement_form().capability_choice(),
        DeliveryStageFormDescriptor::AssetScopeGrant(f) => f.statement_form().capability_choice(),
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(f) => {
            f.credential_form().capability_choice()
        }
        DeliveryStageFormDescriptor::ClaimLineage(f) => {
            f.claimant_parameter_set_form().capability_choice()
        }
    };
    let expected_statement_form =
        CompatibilityStatementFormDescriptor::from_capability_choice(expected_capability);
    if params.compatibility_statement_form != expected_statement_form {
        return Err(
            DeliveryStageCompositionRefusal::CompatibilityStatementFormMismatch {
                expected_form: expected_statement_form,
                actual_form: params.compatibility_statement_form,
            },
        );
    }
    if !params
        .release_form
        .admits_statement_form(params.compatibility_statement_form)
    {
        return Err(
            DeliveryStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: params.release_form,
                statement_form: params.compatibility_statement_form,
                chain_forms: params.selected_form.chain_forms(),
            },
        );
    }
    if let DeliveryStageFormDescriptor::ClaimLineage(claim_form) = params.selected_form {
        let source_statement_form = CompatibilityStatementFormDescriptor::from_capability_choice(
            claim_form.source_parameter_set_form().capability_choice(),
        );
        if !params
            .release_form
            .admits_statement_form(source_statement_form)
        {
            return Err(
                DeliveryStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                    release_form: params.release_form,
                    statement_form: source_statement_form,
                    chain_forms: params.selected_form.chain_forms(),
                },
            );
        }
    }
    if params.selected_form.chain_forms() == SuiteChainFormsIdentifier::Evm
        && params.release_form != ReleaseCompatibilitySetFormDescriptor::DualStage
    {
        return Err(
            DeliveryStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: params.release_form,
                statement_form: params.compatibility_statement_form,
                chain_forms: params.selected_form.chain_forms(),
            },
        );
    }

    let operation_kind = params.selected_form.operation_kind();
    match (
        params.selected_form.verifier_form(),
        params.expected_verifier_form,
    ) {
        (Some(expected_verifier_form), None) => {
            return Err(DeliveryStageCompositionRefusal::MissingVerifierForm {
                operation_kind,
                expected_verifier_form,
            });
        }
        (None, Some(unexpected_verifier_form)) => {
            return Err(DeliveryStageCompositionRefusal::UnexpectedVerifierForm {
                operation_kind,
                unexpected_verifier_form,
            });
        }
        (Some(expected_verifier_form), Some(actual_verifier_form))
            if actual_verifier_form != expected_verifier_form =>
        {
            return Err(DeliveryStageCompositionRefusal::VerifierFormMismatch {
                operation_kind,
                expected_verifier_form,
                actual_verifier_form,
            });
        }
        (Some(_), Some(_)) | (None, None) => {}
    }

    if params
        .selected_form
        .requires_delivery_only_ownership_transition()
        && !params
            .finality_ordering
            .enforces_delivery_only_ownership_guard
    {
        return Err(
            DeliveryStageCompositionRefusal::DeliveryOnlyOwnershipGuardRequired { operation_kind },
        );
    }

    let Some(declared_finality) = declaration.finality_for_operation(operation_kind) else {
        return Err(DeliveryStageCompositionRefusal::UnacceptedDeliveryForm {
            member_id: declaration.member_id(),
            form: params.selected_form,
        });
    };
    if declared_finality
        .finality_mode()
        .must_stand_downstream_of_other_refusal_stages()
        && params
            .finality_ordering
            .has_downstream_or_concurrent_refusal_capable_stage
    {
        return Err(
            DeliveryStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
                operation_kind,
                finality_mode: declared_finality.finality_mode(),
            },
        );
    }
    if declared_finality
        .refusal_capability()
        .can_raise_post_admission_refusal()
        && params
            .finality_ordering
            .has_non_compensable_upstream_or_concurrent_irreversible_stage
    {
        return Err(
            DeliveryStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
                operation_kind,
                refusal_capability: declared_finality.refusal_capability(),
            },
        );
    }
    if declared_finality
        .finality_mode()
        .requires_finalizer_and_compensation()
    {
        if !params.finality_ordering.finalizer_wired_in_plan
            || !params.finality_ordering.compensation_wired_in_plan
        {
            return Err(
                DeliveryStageCompositionRefusal::CompensableWiringMissingInPlan {
                    operation_kind,
                    finalizer_wired: params.finality_ordering.finalizer_wired_in_plan,
                    compensation_wired: params.finality_ordering.compensation_wired_in_plan,
                },
            );
        }
    } else if params.finality_ordering.finalizer_wired_in_plan
        || params.finality_ordering.compensation_wired_in_plan
    {
        return Err(
            DeliveryStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage {
                operation_kind,
                finality_mode: declared_finality.finality_mode(),
            },
        );
    }
    if params.finality_ordering.execution_scope_kind != declared_finality.execution_scope_kind() {
        return Err(DeliveryStageCompositionRefusal::ExecutionScopeMismatch {
            operation_kind,
            declared_scope: declared_finality.execution_scope_kind(),
            requested_scope: params.finality_ordering.execution_scope_kind,
        });
    }
    Ok(declared_finality)
}
