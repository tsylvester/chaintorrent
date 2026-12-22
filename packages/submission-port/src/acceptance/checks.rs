//! Pre-run policy, slot-descriptor, sponsorship, budget, operation, and finality validation helpers for [`super::admit_submission_composition`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    SubmissionFundingMode, SubmissionMemberDeclaration, SubmissionOperationKind,
    SubmissionPlanParameters, SubmissionSlotIdentifier, is_action_sponsorable_on_free_path,
    signed_intent_single_use_form_descriptor,
};

use super::interface::{SubmissionCompositionRefusal, SubmissionInputFormDescriptors};

pub(super) fn validate_transport_and_replay(
    declaration: &SubmissionMemberDeclaration,
    plan_params: &SubmissionPlanParameters,
    input_forms: SubmissionInputFormDescriptors,
) -> Result<(), SubmissionCompositionRefusal> {
    if input_forms.replay_keying_mode != ReplayKeyingModeIdentifier::IntentCounter {
        return Err(SubmissionCompositionRefusal::InvalidReplayKeyingMode {
            actual_mode: input_forms.replay_keying_mode,
        });
    }
    if !input_forms.tls_zero_rtt_disabled {
        return Err(SubmissionCompositionRefusal::TlsZeroRttMustBeDisabled);
    }
    if input_forms.tls_profile_form != plan_params.tls_profile_form() {
        return Err(SubmissionCompositionRefusal::TlsProfileFormPlanMismatch {
            plan_form: plan_params.tls_profile_form(),
            input_form: input_forms.tls_profile_form,
        });
    }
    if !declaration
        .accepted_tls_profile_forms()
        .contains(&input_forms.tls_profile_form)
    {
        return Err(SubmissionCompositionRefusal::TlsProfileFormNotAccepted {
            form_descriptor: input_forms.tls_profile_form,
        });
    }
    Ok(())
}

pub(super) fn validate_funding_and_action(
    declaration: &SubmissionMemberDeclaration,
    plan_params: &SubmissionPlanParameters,
    input_forms: SubmissionInputFormDescriptors,
) -> Result<(), SubmissionCompositionRefusal> {
    if plan_params.payment_class().is_nonzero_paid()
        && !declaration.funding_mode().admits_nonzero_paid()
    {
        return Err(
            SubmissionCompositionRefusal::NonzeroPaidRequiresSelfFunded {
                funding_mode: declaration.funding_mode(),
                payment_class: plan_params.payment_class(),
            },
        );
    }
    if plan_params.funding_mode() != declaration.funding_mode() {
        return Err(SubmissionCompositionRefusal::FundingModeMismatch {
            declaration_mode: declaration.funding_mode(),
            plan_mode: plan_params.funding_mode(),
        });
    }
    if !declaration
        .accepted_payment_classes()
        .contains(&plan_params.payment_class())
    {
        return Err(SubmissionCompositionRefusal::PaymentClassNotAccepted {
            payment_class: plan_params.payment_class(),
        });
    }
    if declaration.funding_mode().is_sponsored()
        && !is_action_sponsorable_on_free_path(input_forms.intent_action)
    {
        return Err(SubmissionCompositionRefusal::UnsponsorableActionRefused {
            action_kind: input_forms.intent_action,
        });
    }
    if !declaration
        .accepted_actions()
        .contains(&input_forms.intent_action)
    {
        return Err(SubmissionCompositionRefusal::IntentActionNotAccepted {
            action_kind: input_forms.intent_action,
        });
    }
    Ok(())
}

pub(super) fn validate_namespace_and_intent_slot(
    declaration: &SubmissionMemberDeclaration,
    plan_params: &SubmissionPlanParameters,
    input_forms: SubmissionInputFormDescriptors,
) -> Result<Option<SingleUseFormDescriptor>, SubmissionCompositionRefusal> {
    let target_namespace = plan_params.target_chain_id().namespace();
    if !declaration
        .accepted_chain_namespaces()
        .contains(&target_namespace)
    {
        return Err(SubmissionCompositionRefusal::ChainNamespaceNotAccepted {
            namespace: target_namespace,
        });
    }
    if input_forms.signed_intent_form != plan_params.signed_intent_form() {
        return Err(SubmissionCompositionRefusal::SignedIntentFormPlanMismatch {
            plan_form: plan_params.signed_intent_form(),
            input_form: input_forms.signed_intent_form,
        });
    }
    if !declaration
        .accepted_signed_intent_forms()
        .contains(&input_forms.signed_intent_form)
    {
        return Err(SubmissionCompositionRefusal::SignedIntentFormNotAccepted {
            form_descriptor: input_forms.signed_intent_form,
        });
    }
    match plan_params.operation_kind() {
        SubmissionOperationKind::SubmitIntent => {
            let expected_form =
                signed_intent_single_use_form_descriptor(input_forms.signed_intent_form);
            match input_forms.signed_intent_single_use_form {
                None => Err(SubmissionCompositionRefusal::MissingSingleUseSignedIntentSlot),
                Some(actual_form) if actual_form != expected_form => Err(
                    SubmissionCompositionRefusal::SignedIntentSingleUseFormMismatch {
                        expected_form,
                        actual_form,
                    },
                ),
                Some(_) => Ok(Some(expected_form)),
            }
        }
        SubmissionOperationKind::QueryReceipt
        | SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => {
            if let Some(actual_form) = input_forms.signed_intent_single_use_form {
                return Err(
                    SubmissionCompositionRefusal::UnexpectedSingleUseSignedIntentSlot {
                        operation_kind: plan_params.operation_kind(),
                        actual_form,
                    },
                );
            }
            Ok(None)
        }
    }
}

pub(super) fn validate_sponsorship_and_quota(
    declaration: &SubmissionMemberDeclaration,
    plan_params: &SubmissionPlanParameters,
    input_forms: SubmissionInputFormDescriptors,
) -> Result<(), SubmissionCompositionRefusal> {
    match declaration.funding_mode() {
        SubmissionFundingMode::SelfFunded => {
            if input_forms.sponsorship_envelope_form.is_some()
                || input_forms.quota_allowance_form.is_some()
            {
                return Err(SubmissionCompositionRefusal::SelfFundedForbidsSponsorship);
            }
            Ok(())
        }
        SubmissionFundingMode::Sponsored => {
            if plan_params.max_sponsor_units() > declaration.max_sponsor_units() {
                tracing::warn!(
                    setting = "max_sponsor_units",
                    member = declaration.identifier().name(),
                    plan_units = plan_params.max_sponsor_units(),
                    declaration_max_units = declaration.max_sponsor_units(),
                    "submission plan sponsor units exceed member declaration bound"
                );
                return Err(
                    SubmissionCompositionRefusal::SponsorUnitsExceedDeclaration {
                        plan_units: plan_params.max_sponsor_units(),
                        declaration_max_units: declaration.max_sponsor_units(),
                    },
                );
            }
            if let Some(form_descriptor) = plan_params.sponsorship_envelope_form()
                && !declaration
                    .accepted_sponsorship_envelope_forms()
                    .contains(&form_descriptor)
            {
                return Err(
                    SubmissionCompositionRefusal::SponsorshipEnvelopeFormNotAccepted {
                        form_descriptor,
                    },
                );
            }
            if let Some(form_descriptor) = plan_params.quota_allowance_form()
                && !declaration
                    .accepted_quota_allowance_forms()
                    .contains(&form_descriptor)
            {
                return Err(
                    SubmissionCompositionRefusal::QuotaAllowanceFormNotAccepted { form_descriptor },
                );
            }
            match plan_params.operation_kind() {
                SubmissionOperationKind::SubmitIntent => {
                    if input_forms.sponsorship_envelope_form
                        != plan_params.sponsorship_envelope_form()
                    {
                        return Err(
                            SubmissionCompositionRefusal::SponsorshipEnvelopeSlotPlanMismatch {
                                plan_form: plan_params.sponsorship_envelope_form(),
                                input_form: input_forms.sponsorship_envelope_form,
                            },
                        );
                    }
                    if input_forms.quota_allowance_form != plan_params.quota_allowance_form() {
                        return Err(
                            SubmissionCompositionRefusal::QuotaAllowanceSlotPlanMismatch {
                                plan_form: plan_params.quota_allowance_form(),
                                input_form: input_forms.quota_allowance_form,
                            },
                        );
                    }
                    Ok(())
                }
                SubmissionOperationKind::QueryReceipt
                | SubmissionOperationKind::CompensateProvisional
                | SubmissionOperationKind::FinalizeProvisional => {
                    if input_forms.sponsorship_envelope_form.is_some() {
                        return Err(
                            SubmissionCompositionRefusal::UnexpectedSponsorshipSlotForOperation {
                                operation_kind: plan_params.operation_kind(),
                                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                            },
                        );
                    }
                    if input_forms.quota_allowance_form.is_some() {
                        return Err(
                            SubmissionCompositionRefusal::UnexpectedSponsorshipSlotForOperation {
                                operation_kind: plan_params.operation_kind(),
                                slot: SubmissionSlotIdentifier::QuotaAllowance,
                            },
                        );
                    }
                    Ok(())
                }
            }
        }
    }
}

pub(super) fn validate_bounds_operation_and_finality(
    declaration: &SubmissionMemberDeclaration,
    plan_params: &SubmissionPlanParameters,
) -> Result<(), SubmissionCompositionRefusal> {
    if plan_params.max_call_payload_bytes() > declaration.max_call_payload_bytes() {
        tracing::warn!(
            setting = "max_call_payload_bytes",
            member = declaration.identifier().name(),
            plan_max_bytes = plan_params.max_call_payload_bytes(),
            declaration_max_bytes = declaration.max_call_payload_bytes(),
            "submission plan call payload bound exceeds member declaration bound"
        );
        return Err(
            SubmissionCompositionRefusal::CallPayloadBoundExceedsDeclaration {
                plan_max_bytes: plan_params.max_call_payload_bytes(),
                declaration_max_bytes: declaration.max_call_payload_bytes(),
            },
        );
    }
    if !declaration
        .supported_confirmation_tiers()
        .contains(&plan_params.minimum_confirmation_tier())
    {
        return Err(SubmissionCompositionRefusal::ConfirmationTierNotSupported {
            tier: plan_params.minimum_confirmation_tier(),
        });
    }
    if !declaration
        .supported_operations()
        .contains(&plan_params.operation_kind())
    {
        return Err(SubmissionCompositionRefusal::OperationNotSupported {
            operation_kind: plan_params.operation_kind(),
        });
    }
    match plan_params.operation_kind() {
        SubmissionOperationKind::SubmitIntent => {
            if plan_params.finality_mode() != declaration.finality_mode() {
                return Err(SubmissionCompositionRefusal::MemberFinalityMismatch {
                    declaration_mode: declaration.finality_mode(),
                    plan_mode: plan_params.finality_mode(),
                });
            }
        }
        SubmissionOperationKind::QueryReceipt
        | SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => {}
    }
    Ok(())
}
