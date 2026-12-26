//! Pre-effect state guards and borrow-only receipt, `XA-11` TLS 1.3, sponsorship, quota, and composition admission for [`super::SubmissionPortSubstitute`].

use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, SignedIntentProduct, SignedIntentReceiptParams, SignedIntentView,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView,
};

use crate::acceptance::{
    SubmissionCompositionRefusal, SubmissionInputFormDescriptors, admit_submission_composition,
};
use crate::declaration::{
    QuotaAllowance, QuotaAllowanceReceiptParams, QuotaAllowanceView, SponsorshipEnvelope,
    SponsorshipEnvelopeReceiptParams, SponsorshipEnvelopeView, SubmissionDeduplicationKey,
    SubmissionIdentifier, SubmissionOperationKind, SubmissionPaymentClassForm,
    SubmissionSlotIdentifier, signed_intent_single_use_form_descriptor,
};
use crate::error::{
    NonIntentCounterReplayMode, NonzeroPaidPaymentClassForm, PreEffectRecoveryAction,
    PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
    SponsoredSubmissionFundingMode, SubmissionError, SubmissionMemberErrorOutcome,
    TypedSubmissionMemberErrorParams, TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
    UnsponsorableIntentAction, ValueRefusalRecoveryAction,
};
use crate::port::{SubmissionInvocationEnvelope, SubmissionPortParams, SubmissionPortPayload};

use super::interface::{
    SubmissionPortSubstitute, SubmissionSubstituteMemberError, SubmissionSubstituteState,
};

pub(super) struct ValidatedInvokeContext {
    pub(super) deduplication_key: SubmissionDeduplicationKey,
    pub(super) unconsumed_signed_intent: Option<SignedIntentProduct>,
    pub(super) sponsorship_view: Option<SponsorshipEnvelopeView>,
    pub(super) quota: Option<(QuotaAllowance, QuotaAllowanceView)>,
}

fn tls_zero_rtt_disabled(view: &TlsProfileDescriptorView) -> bool {
    match view {
        TlsProfileDescriptorView::PinnedMlDsa87Channel(v) => !v.zero_rtt_early_data_enabled,
        TlsProfileDescriptorView::WebPkiBrowserEndpoint(v) => !v.zero_rtt_early_data_enabled,
    }
}

pub(super) fn extract_quota_remaining(view: &QuotaAllowanceView) -> u64 {
    match view {
        QuotaAllowanceView::PeriodicWindow(v) => v.remaining_units,
        QuotaAllowanceView::AllowedActions(v) => v.remaining_units,
        QuotaAllowanceView::PeriodicAllowedActions(v) => v.remaining_units,
    }
}

fn extract_quota_chain_and_grantee(view: &QuotaAllowanceView) -> (&Caip2ChainId, &PrincipalId) {
    match view {
        QuotaAllowanceView::PeriodicWindow(v) => (&v.chain_id, &v.grantee_principal),
        QuotaAllowanceView::AllowedActions(v) => (&v.chain_id, &v.grantee_principal),
        QuotaAllowanceView::PeriodicAllowedActions(v) => (&v.chain_id, &v.grantee_principal),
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

fn map_composition_refusal_to_detail(
    refusal: SubmissionCompositionRefusal,
    tls_profile_form: TlsProfileDescriptorFormDescriptor,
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
                action_kind: UnsponsorableIntentAction::Lock,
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
        | SubmissionCompositionRefusal::SponsorUnitsExceedDeclaration { .. }
        | SubmissionCompositionRefusal::SponsorshipEnvelopeFormNotAccepted { .. }
        | SubmissionCompositionRefusal::SponsorshipEnvelopeSlotPlanMismatch { .. } => {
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
        SubmissionCompositionRefusal::CallPayloadBoundExceedsDeclaration { .. }
        | SubmissionCompositionRefusal::FundingModeMismatch { .. }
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

pub(super) fn make_pre_effect_refusal(
    identifier: SubmissionIdentifier,
    disposition: PreEffectSubmissionDisposition,
    detail: PreEffectSubmissionRefusalDetail,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> SubmissionError {
    SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
        refusal: TypedSubmissionRefusal::PreEffect {
            disposition,
            identifier: Some(identifier),
            detail,
            unconsumed_signed_intent,
        },
    })
}

impl SubmissionPortSubstitute {
    pub(super) fn check_outer_pre_effect_state(
        &self,
        active_state: SubmissionSubstituteState,
        params: &SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> Result<SubmissionPortPayload, SubmissionError> {
        let operation_kind = params.plan_params.operation_kind();
        let identifier = self.declaration.identifier();
        match active_state {
            SubmissionSubstituteState::PreEffectUnavailable => {
                let unconsumed = match payload.envelope {
                    SubmissionInvocationEnvelope::Fresh(fresh) => Some(fresh.signed_intent),
                    SubmissionInvocationEnvelope::ResumeByKey(_) => None,
                };
                Err(SubmissionError::from_typed_member_source(
                    TypedSubmissionMemberErrorParams {
                        identifier,
                        member_source: Box::new(
                            SubmissionSubstituteMemberError::TransportUnavailable {
                                operation_kind,
                            },
                        ),
                        outcome: SubmissionMemberErrorOutcome::PreEffectFailure {
                            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                            unconsumed_signed_intent: unconsumed,
                        },
                    },
                ))
            }
            SubmissionSubstituteState::PreEffectPolicyRejected => {
                let unconsumed = match payload.envelope {
                    SubmissionInvocationEnvelope::Fresh(fresh) => Some(fresh.signed_intent),
                    SubmissionInvocationEnvelope::ResumeByKey(_) => None,
                };
                Err(SubmissionError::from_typed_member_source(
                    TypedSubmissionMemberErrorParams {
                        identifier,
                        member_source: Box::new(SubmissionSubstituteMemberError::PolicyRejected {
                            operation_kind,
                        }),
                        outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                            recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                            unconsumed_signed_intent: unconsumed,
                        },
                    },
                ))
            }
            SubmissionSubstituteState::DeadlineElapsedBeforeEffect => {
                let unconsumed = match payload.envelope {
                    SubmissionInvocationEnvelope::Fresh(fresh) => Some(fresh.signed_intent),
                    SubmissionInvocationEnvelope::ResumeByKey(_) => None,
                };
                Err(SubmissionError::from_typed_member_source(
                    TypedSubmissionMemberErrorParams {
                        identifier,
                        member_source: Box::new(
                            SubmissionSubstituteMemberError::DeadlineElapsedBeforeBroadcast {
                                operation_kind,
                                deadline_millis: params.plan_params.deadline_millis(),
                            },
                        ),
                        outcome: SubmissionMemberErrorOutcome::PreEffectFailure {
                            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                            unconsumed_signed_intent: unconsumed,
                        },
                    },
                ))
            }
            SubmissionSubstituteState::Healthy
            | SubmissionSubstituteState::AmbiguousBroadcastInFlight
            | SubmissionSubstituteState::SponsorPoolDepleted
            | SubmissionSubstituteState::SettledPostEffectRevert => Ok(payload),
        }
    }

    pub(super) fn validate_receipt_tls_and_composition(
        &self,
        params: &SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> Result<ValidatedInvokeContext, SubmissionError> {
        let plan = &params.plan_params;
        let operation_kind = plan.operation_kind();
        let identifier = self.declaration.identifier();
        match payload.envelope {
            SubmissionInvocationEnvelope::Fresh(fresh) => {
                if operation_kind != SubmissionOperationKind::SubmitIntent {
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                            slot: SubmissionSlotIdentifier::SignedIntent,
                        },
                        Some(fresh.signed_intent),
                    ));
                }
                let tls_form = fresh.tls_profile.form_descriptor();
                let Ok(tls_view) = self.declaration.admits_tls_profile(&fresh.tls_profile) else {
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        PreEffectSubmissionRefusalDetail::TlsProfileRefused {
                            form_descriptor: tls_form,
                        },
                        Some(fresh.signed_intent),
                    ));
                };
                let intent_form = fresh.signed_intent.form_descriptor();
                let Ok(intent_view) =
                    fresh
                        .signed_intent
                        .decode_receipt(SignedIntentReceiptParams {
                            accepted_form: plan.signed_intent_form(),
                        })
                else {
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                            slot: SubmissionSlotIdentifier::SignedIntent,
                        },
                        Some(fresh.signed_intent),
                    ));
                };
                let (intent_chain_num, call_payload_len, intent_action, replay_mode) =
                    match &intent_view {
                        SignedIntentView::EvmEip712(v) => (
                            v.chain_id,
                            v.call_payload.len(),
                            v.action_kind,
                            v.intent_nonce.replay_mode(),
                        ),
                        SignedIntentView::PqNativeMlDsa87(v) => (
                            v.chain_id,
                            v.call_payload.len(),
                            v.action_kind,
                            v.intent_nonce.replay_mode(),
                        ),
                    };
                if call_payload_len > plan.max_call_payload_bytes() {
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                            slot: SubmissionSlotIdentifier::SignedIntent,
                        },
                        Some(fresh.signed_intent),
                    ));
                }
                if intent_chain_num != plan.target_chain_id().chain_id() {
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                            slot: SubmissionSlotIdentifier::SignedIntent,
                        },
                        Some(fresh.signed_intent),
                    ));
                }
                let input_forms = SubmissionInputFormDescriptors {
                    signed_intent_form: intent_form,
                    signed_intent_single_use_form: Some(signed_intent_single_use_form_descriptor(
                        intent_form,
                    )),
                    intent_action,
                    replay_keying_mode: replay_mode,
                    tls_profile_form: tls_form,
                    tls_zero_rtt_disabled: tls_zero_rtt_disabled(&tls_view),
                    sponsorship_envelope_form: fresh
                        .sponsorship_envelope
                        .as_ref()
                        .map(SponsorshipEnvelope::form_descriptor),
                    quota_allowance_form: fresh
                        .quota_allowance
                        .as_ref()
                        .map(QuotaAllowance::form_descriptor),
                };
                if let Err(refusal) =
                    admit_submission_composition(&self.declaration, plan, input_forms)
                {
                    let detail = map_composition_refusal_to_detail(refusal, tls_form);
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        detail,
                        Some(fresh.signed_intent),
                    ));
                }
                let Ok(deduplication_key) =
                    SubmissionDeduplicationKey::from_signed_intent_view(&intent_view)
                else {
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                            slot: SubmissionSlotIdentifier::SignedIntent,
                        },
                        Some(fresh.signed_intent),
                    ));
                };
                let sponsorship_view = if let Some(envelope) = &fresh.sponsorship_envelope {
                    let Some(accepted_form) = plan.sponsorship_envelope_form() else {
                        return Err(make_pre_effect_refusal(
                            identifier,
                            PreEffectSubmissionDisposition::ValueRefusal,
                            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                            },
                            Some(fresh.signed_intent),
                        ));
                    };
                    let Ok(view) =
                        envelope.decode_receipt(SponsorshipEnvelopeReceiptParams { accepted_form })
                    else {
                        return Err(make_pre_effect_refusal(
                            identifier,
                            PreEffectSubmissionDisposition::ValueRefusal,
                            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                            },
                            Some(fresh.signed_intent),
                        ));
                    };
                    if view.chain_id != *deduplication_key.chain_id()
                        || view.beneficiary_principal != *deduplication_key.acting_identity()
                        || view.intent_nonce != deduplication_key.intent_nonce()
                        || view.unsigned_intent_digest
                            != *deduplication_key.unsigned_intent_commitment()
                    {
                        return Err(make_pre_effect_refusal(
                            identifier,
                            PreEffectSubmissionDisposition::ValueRefusal,
                            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                            },
                            Some(fresh.signed_intent),
                        ));
                    }
                    Some(view)
                } else {
                    None
                };
                let quota = if let Some(allowance) = fresh.quota_allowance {
                    let Some(accepted_form) = plan.quota_allowance_form() else {
                        return Err(make_pre_effect_refusal(
                            identifier,
                            PreEffectSubmissionDisposition::ValueRefusal,
                            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                                slot: SubmissionSlotIdentifier::QuotaAllowance,
                            },
                            Some(fresh.signed_intent),
                        ));
                    };
                    let Ok(view) =
                        allowance.decode_receipt(QuotaAllowanceReceiptParams { accepted_form })
                    else {
                        return Err(make_pre_effect_refusal(
                            identifier,
                            PreEffectSubmissionDisposition::ValueRefusal,
                            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                                slot: SubmissionSlotIdentifier::QuotaAllowance,
                            },
                            Some(fresh.signed_intent),
                        ));
                    };
                    let (q_chain, q_grantee) = extract_quota_chain_and_grantee(&view);
                    if q_chain != deduplication_key.chain_id()
                        || q_grantee != deduplication_key.acting_identity()
                    {
                        return Err(make_pre_effect_refusal(
                            identifier,
                            PreEffectSubmissionDisposition::ValueRefusal,
                            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                                slot: SubmissionSlotIdentifier::QuotaAllowance,
                            },
                            Some(fresh.signed_intent),
                        ));
                    }
                    Some((allowance, view))
                } else {
                    None
                };
                Ok(ValidatedInvokeContext {
                    deduplication_key,
                    unconsumed_signed_intent: Some(fresh.signed_intent),
                    sponsorship_view,
                    quota,
                })
            }
            SubmissionInvocationEnvelope::ResumeByKey(keyed) => {
                let tls_form = keyed.tls_profile.form_descriptor();
                let Ok(tls_view) = self.declaration.admits_tls_profile(&keyed.tls_profile) else {
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        PreEffectSubmissionRefusalDetail::TlsProfileRefused {
                            form_descriptor: tls_form,
                        },
                        None,
                    ));
                };
                if keyed.deduplication_key.chain_id() != plan.target_chain_id() {
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                            slot: SubmissionSlotIdentifier::SignedIntent,
                        },
                        None,
                    ));
                }
                let input_forms = SubmissionInputFormDescriptors {
                    signed_intent_form: plan.signed_intent_form(),
                    signed_intent_single_use_form: if operation_kind
                        == SubmissionOperationKind::SubmitIntent
                    {
                        Some(signed_intent_single_use_form_descriptor(
                            plan.signed_intent_form(),
                        ))
                    } else {
                        None
                    },
                    intent_action: keyed.deduplication_key.action_kind(),
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    tls_profile_form: tls_form,
                    tls_zero_rtt_disabled: tls_zero_rtt_disabled(&tls_view),
                    sponsorship_envelope_form: if operation_kind
                        == SubmissionOperationKind::SubmitIntent
                    {
                        plan.sponsorship_envelope_form()
                    } else {
                        None
                    },
                    quota_allowance_form: if operation_kind == SubmissionOperationKind::SubmitIntent
                    {
                        plan.quota_allowance_form()
                    } else {
                        None
                    },
                };
                if let Err(refusal) =
                    admit_submission_composition(&self.declaration, plan, input_forms)
                {
                    let detail = map_composition_refusal_to_detail(refusal, tls_form);
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::ValueRefusal,
                        detail,
                        None,
                    ));
                }
                Ok(ValidatedInvokeContext {
                    deduplication_key: keyed.deduplication_key,
                    unconsumed_signed_intent: None,
                    sponsorship_view: None,
                    quota: None,
                })
            }
        }
    }
}
