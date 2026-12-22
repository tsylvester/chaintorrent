//! Direct workspace `tracing` instrumentation and composition-refusal-to-error mapping helpers for [`super::SubmissionPortSubstitute`].

use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::acceptance::SubmissionCompositionRefusal;
use crate::declaration::{
    SubmissionIdentifier, SubmissionMemberDeclaration, SubmissionPaymentClassForm,
    SubmissionPlanParameters, SubmissionSlotIdentifier,
};
use crate::error::{
    NonIntentCounterReplayMode, NonzeroPaidPaymentClassForm, PreEffectSubmissionRefusalDetail,
    SponsoredSubmissionFundingMode, SubmissionError, SubmissionRefusalDetail,
};
use crate::port::{SubmissionOutput, SubmissionPortPayload, SubmissionPortReturn};

use super::interface::SubmissionSubstituteState;

pub(super) fn build_invoke_span(
    declaration: &SubmissionMemberDeclaration,
    plan_params: &SubmissionPlanParameters,
    payload: &SubmissionPortPayload,
    active_state: SubmissionSubstituteState,
) -> tracing::Span {
    let member_identifier = declaration.identifier().name();
    let funding_mode = declaration.funding_mode().name();
    let operation_kind = plan_params.operation_kind().name();
    let finality_mode = plan_params.finality_mode().name();
    let payment_class = plan_params.payment_class().name();
    let chain_namespace = plan_params.target_chain_id().namespace().name();
    let state_name = active_state.name();
    let stage_key_scope = payload.idempotency_key.execution_scope_kind().name();
    let stage_key_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis();
    tracing::info_span!(
        "submission_substitute_invoke",
        member_identifier = member_identifier,
        funding_mode = funding_mode,
        operation_kind = operation_kind,
        finality_mode = finality_mode,
        payment_class = payment_class,
        chain_namespace = chain_namespace,
        active_state = state_name,
        stage_key_scope = stage_key_scope,
        stage_key_issued_at_unix_millis = stage_key_issued_at_unix_millis,
    )
}

pub(super) fn emit_setting_event(setting: &'static str, member_identifier: SubmissionIdentifier) {
    tracing::warn!(
        setting = setting,
        member_identifier = member_identifier.name(),
        "submission_substitute_setting_triggered"
    );
}

pub(super) fn emit_outcome_event(outcome: &SubmissionPortReturn) {
    match outcome {
        Ok(output) => {
            let (output_kind, receipt_form) = match output {
                SubmissionOutput::Receipt(receipt) => ("receipt", receipt.form_descriptor().name()),
                SubmissionOutput::Pending(_) => ("pending", "none"),
                SubmissionOutput::Absent(_) => ("absent", "none"),
                SubmissionOutput::ObservedRefusal(_) => ("observed_refusal", "none"),
            };
            tracing::info!(
                outcome = "ok",
                duration_millis = 0_u64,
                output_kind = output_kind,
                receipt_form = receipt_form,
                "submission_substitute_invoke_completed"
            );
        }
        Err(error) => {
            let refusal_detail = error
                .refusal_detail()
                .map_or("none", SubmissionRefusalDetail::name);
            tracing::warn!(
                outcome = "err",
                duration_millis = 0_u64,
                disposition = error.disposition().name(),
                recovery_action = error.recovery_action().name(),
                cause_kind = error.cause_kind().name(),
                refusal_detail = refusal_detail,
                has_unconsumed_signed_intent = error.has_unconsumed_signed_intent(),
                "submission_substitute_invoke_refused"
            );
        }
    }
}

fn narrow_nonzero_paid(payment_class: SubmissionPaymentClassForm) -> NonzeroPaidPaymentClassForm {
    match payment_class {
        SubmissionPaymentClassForm::NonzeroPaidNative
        | SubmissionPaymentClassForm::ZeroPricedFreePath => NonzeroPaidPaymentClassForm::Native,
        SubmissionPaymentClassForm::NonzeroPaidContractAsset => {
            NonzeroPaidPaymentClassForm::ContractAsset
        }
        SubmissionPaymentClassForm::NonzeroPaidDigest => NonzeroPaidPaymentClassForm::Digest,
    }
}

fn narrow_non_intent_counter(mode: ReplayKeyingModeIdentifier) -> NonIntentCounterReplayMode {
    match mode {
        ReplayKeyingModeIdentifier::VoucherIdentifier
        | ReplayKeyingModeIdentifier::IntentCounter => {
            NonIntentCounterReplayMode::VoucherIdentifier
        }
        ReplayKeyingModeIdentifier::RotationCounter => NonIntentCounterReplayMode::RotationCounter,
    }
}

pub(super) fn map_composition_refusal_to_detail(
    refusal: SubmissionCompositionRefusal,
    tls_profile_form: TlsProfileDescriptorFormDescriptor,
    member_identifier: SubmissionIdentifier,
) -> PreEffectSubmissionRefusalDetail {
    match refusal {
        SubmissionCompositionRefusal::NonzeroPaidRequiresSelfFunded { payment_class, .. } => {
            PreEffectSubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
                funding_mode: SponsoredSubmissionFundingMode::Sponsored,
                payment_class: narrow_nonzero_paid(payment_class),
            }
        }
        SubmissionCompositionRefusal::UnsponsorableActionRefused { .. } => {
            PreEffectSubmissionRefusalDetail::UnsponsorableActionRefused {
                action_kind: crate::error::UnsponsorableIntentAction::Lock,
            }
        }
        SubmissionCompositionRefusal::InvalidReplayKeyingMode { actual_mode } => {
            PreEffectSubmissionRefusalDetail::ReplayPolicyRefused {
                replay_mode: narrow_non_intent_counter(actual_mode),
            }
        }
        SubmissionCompositionRefusal::TlsZeroRttMustBeDisabled
        | SubmissionCompositionRefusal::TlsProfileFormPlanMismatch { .. }
        | SubmissionCompositionRefusal::TlsProfileFormNotAccepted { .. } => {
            PreEffectSubmissionRefusalDetail::TlsProfileRefused {
                form_descriptor: tls_profile_form,
            }
        }
        SubmissionCompositionRefusal::SelfFundedForbidsSponsorship
        | SubmissionCompositionRefusal::SponsorshipEnvelopeFormNotAccepted { .. }
        | SubmissionCompositionRefusal::SponsorshipEnvelopeSlotPlanMismatch { .. } => {
            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
            }
        }
        SubmissionCompositionRefusal::SponsorUnitsExceedDeclaration { .. } => {
            emit_setting_event("declaration.max_sponsor_units", member_identifier);
            emit_setting_event(
                "submission_plan_params.max_sponsor_units",
                member_identifier,
            );
            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
            }
        }
        SubmissionCompositionRefusal::QuotaAllowanceFormNotAccepted { .. }
        | SubmissionCompositionRefusal::QuotaAllowanceSlotPlanMismatch { .. } => {
            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::QuotaAllowance,
            }
        }
        SubmissionCompositionRefusal::UnexpectedSponsorshipSlotForOperation { slot, .. } => {
            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal { slot }
        }
        SubmissionCompositionRefusal::CallPayloadBoundExceedsDeclaration { .. } => {
            emit_setting_event(
                "submission_plan_params.max_call_payload_bytes",
                member_identifier,
            );
            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::SignedIntent,
            }
        }
        SubmissionCompositionRefusal::FundingModeMismatch { .. }
        | SubmissionCompositionRefusal::PaymentClassNotAccepted { .. }
        | SubmissionCompositionRefusal::IntentActionNotAccepted { .. }
        | SubmissionCompositionRefusal::ChainNamespaceNotAccepted { .. }
        | SubmissionCompositionRefusal::SignedIntentFormPlanMismatch { .. }
        | SubmissionCompositionRefusal::SignedIntentFormNotAccepted { .. }
        | SubmissionCompositionRefusal::MissingSingleUseSignedIntentSlot
        | SubmissionCompositionRefusal::SignedIntentSingleUseFormMismatch { .. }
        | SubmissionCompositionRefusal::UnexpectedSingleUseSignedIntentSlot { .. }
        | SubmissionCompositionRefusal::ConfirmationTierNotSupported { .. }
        | SubmissionCompositionRefusal::OperationNotSupported { .. }
        | SubmissionCompositionRefusal::MemberFinalityMismatch { .. } => {
            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::SignedIntent,
            }
        }
    }
}

pub(super) fn finalize_outcome(outcome: SubmissionPortReturn) -> SubmissionPortReturn {
    emit_outcome_event(&outcome);
    outcome
}

pub(super) fn ready_err(error: SubmissionError) -> SubmissionPortReturn {
    finalize_outcome(Err(error))
}
