//! Pre-decode policy acceptance and receipt-decoding helper for [`super::invoke_fresh`].

use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, SignedIntentProduct, SignedIntentReceiptParams, SignedIntentView,
};
use protocol_products::key_commitment::TlsProfileDescriptorReceiptParams;
use submission_port::acceptance::{SubmissionInputFormDescriptors, admit_submission_composition};
use submission_port::declaration::{
    QuotaAllowance, QuotaAllowanceReceiptParams, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeReceiptParams, SponsorshipEnvelopeView, SubmissionDeduplicationKey,
    SubmissionFundingMode, SubmissionPaymentClassForm, SubmissionPlanParameters,
    signed_intent_single_use_form_descriptor,
};
use submission_port::error::{SubmissionError, ValueRefusalRecoveryAction};
use submission_port::port::SubmissionFreshInput;

use crate::error::{PaymasterSponsorshipPolicyFault, PaymasterSubmissionErrorKind};

use super::interface::PaymasterSubmissionAdapter;
use super::invoke_helpers::intent_metadata;
use super::telemetry::make_value_refusal_err;

pub(super) struct ValidatedFreshInputs {
    pub(super) signed_intent: SignedIntentProduct,
    pub(super) intent_view: SignedIntentView,
    pub(super) action_kind: IntentActionKind,
    pub(super) intent_expires_at: u64,
    pub(super) decoded_sponsorship:
        Option<(SponsorshipEnvelopeFormDescriptor, SponsorshipEnvelopeView)>,
    pub(super) quota_allowance: Option<QuotaAllowance>,
    pub(super) dedup_key: SubmissionDeduplicationKey,
}

pub(super) fn validate_fresh_inputs(
    adapter: &PaymasterSubmissionAdapter,
    plan_params: &SubmissionPlanParameters,
    fresh: SubmissionFreshInput,
) -> Result<ValidatedFreshInputs, SubmissionError> {
    let op = plan_params.operation_kind();
    let target_chain = plan_params.target_chain_id().clone();
    let chain_ns = target_chain.namespace();

    if plan_params.payment_class() != SubmissionPaymentClassForm::ZeroPricedFreePath {
        return Err(make_value_refusal_err(
            op,
            PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::NonzeroPaidIntent,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(plan_params.payment_class()),
                action_kind: None,
                chain_namespace: Some(chain_ns),
            },
            ValueRefusalRecoveryAction::FundSelfFundedRoute,
            Some(fresh.signed_intent),
            "nonzero_paid_intent",
        ));
    }

    if !adapter
        .settings
        .admitted_chain_ids()
        .contains(&target_chain)
    {
        return Err(make_value_refusal_err(
            op,
            PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::ChainNamespaceUnsupported,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(plan_params.payment_class()),
                action_kind: None,
                chain_namespace: Some(chain_ns),
            },
            ValueRefusalRecoveryAction::CorrectInputAndRetry,
            Some(fresh.signed_intent),
            "chain_id_not_admitted",
        ));
    }

    if adapter
        .declaration
        .admits_tls_profile(&fresh.tls_profile)
        .is_err()
        || fresh
            .tls_profile
            .decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: plan_params.tls_profile_form(),
            })
            .is_err()
    {
        return Err(make_value_refusal_err(
            op,
            PaymasterSubmissionErrorKind::TlsChannelRejected {
                expected_profile_form: plan_params.tls_profile_form(),
                zero_rtt_detected: false,
            },
            ValueRefusalRecoveryAction::CorrectInputAndRetry,
            Some(fresh.signed_intent),
            "tls_profile_rejected",
        ));
    }

    let intent_view = match fresh
        .signed_intent
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: plan_params.signed_intent_form(),
        }) {
        Ok(view) => view,
        Err(_) => {
            return Err(make_value_refusal_err(
                op,
                PaymasterSubmissionErrorKind::SponsorshipPolicy {
                    fault: PaymasterSponsorshipPolicyFault::SponsorSignatureInvalid,
                    funding_mode: SubmissionFundingMode::Sponsored,
                    payment_class: Some(plan_params.payment_class()),
                    action_kind: None,
                    chain_namespace: Some(chain_ns),
                },
                ValueRefusalRecoveryAction::CorrectInputAndRetry,
                Some(fresh.signed_intent),
                "signed_intent_decode_refused",
            ));
        }
    };

    let (action_kind, intent_nonce, intent_expires_at, call_payload_len, signer_scheme) =
        intent_metadata(&intent_view);

    if !adapter.signature_identifiers.contains_key(&signer_scheme)
        || !adapter.chain_identifiers.contains_key(&chain_ns)
    {
        return Err(make_value_refusal_err(
            op,
            PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::SponsorSignatureInvalid,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(plan_params.payment_class()),
                action_kind: Some(action_kind),
                chain_namespace: Some(chain_ns),
            },
            ValueRefusalRecoveryAction::CorrectInputAndRetry,
            Some(fresh.signed_intent),
            "signer_scheme_or_chain_unwired",
        ));
    }

    if action_kind == IntentActionKind::Lock {
        return Err(make_value_refusal_err(
            op,
            PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::UnsponsorableLockAction,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(plan_params.payment_class()),
                action_kind: Some(action_kind),
                chain_namespace: Some(chain_ns),
            },
            ValueRefusalRecoveryAction::FundSelfFundedRoute,
            Some(fresh.signed_intent),
            "unsponsorable_lock_action",
        ));
    }

    let input_forms = SubmissionInputFormDescriptors {
        signed_intent_form: fresh.signed_intent.form_descriptor(),
        signed_intent_single_use_form: Some(signed_intent_single_use_form_descriptor(
            fresh.signed_intent.form_descriptor(),
        )),
        intent_action: action_kind,
        replay_keying_mode: intent_nonce.replay_mode(),
        tls_profile_form: fresh.tls_profile.form_descriptor(),
        tls_zero_rtt_disabled: true,
        sponsorship_envelope_form: fresh
            .sponsorship_envelope
            .as_ref()
            .map(submission_port::declaration::SponsorshipEnvelope::form_descriptor),
        quota_allowance_form: fresh
            .quota_allowance
            .as_ref()
            .map(QuotaAllowance::form_descriptor),
    };
    if admit_submission_composition(&adapter.declaration, plan_params, input_forms).is_err()
        || call_payload_len > plan_params.max_call_payload_bytes()
    {
        return Err(make_value_refusal_err(
            op,
            PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::SponsorBudgetExceeded,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(plan_params.payment_class()),
                action_kind: Some(action_kind),
                chain_namespace: Some(chain_ns),
            },
            ValueRefusalRecoveryAction::CorrectInputAndRetry,
            Some(fresh.signed_intent),
            "composition_admission_refused",
        ));
    }

    let decoded_sponsorship = match (
        &fresh.sponsorship_envelope,
        plan_params.sponsorship_envelope_form(),
    ) {
        (Some(env), Some(expected_form)) => {
            match env.decode_receipt(SponsorshipEnvelopeReceiptParams {
                accepted_form: expected_form,
            }) {
                Ok(view) => Some((expected_form, view)),
                Err(_) => {
                    return Err(make_value_refusal_err(
                        op,
                        PaymasterSubmissionErrorKind::SponsorshipPolicy {
                            fault: PaymasterSponsorshipPolicyFault::SponsorSignatureInvalid,
                            funding_mode: SubmissionFundingMode::Sponsored,
                            payment_class: Some(plan_params.payment_class()),
                            action_kind: Some(action_kind),
                            chain_namespace: Some(chain_ns),
                        },
                        ValueRefusalRecoveryAction::CorrectInputAndRetry,
                        Some(fresh.signed_intent),
                        "sponsorship_decode_refused",
                    ));
                }
            }
        }
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => {
            return Err(make_value_refusal_err(
                op,
                PaymasterSubmissionErrorKind::SponsorshipPolicy {
                    fault: PaymasterSponsorshipPolicyFault::SponsorSignatureInvalid,
                    funding_mode: SubmissionFundingMode::Sponsored,
                    payment_class: Some(plan_params.payment_class()),
                    action_kind: Some(action_kind),
                    chain_namespace: Some(chain_ns),
                },
                ValueRefusalRecoveryAction::CorrectInputAndRetry,
                Some(fresh.signed_intent),
                "sponsorship_slot_mismatch",
            ));
        }
    };

    let quota_allowance = match (fresh.quota_allowance, plan_params.quota_allowance_form()) {
        (Some(quota), Some(expected_form)) => {
            if quota
                .decode_receipt(QuotaAllowanceReceiptParams {
                    accepted_form: expected_form,
                })
                .is_err()
            {
                return Err(make_value_refusal_err(
                    op,
                    PaymasterSubmissionErrorKind::SponsorshipPolicy {
                        fault: PaymasterSponsorshipPolicyFault::QuotaAllowanceExhausted,
                        funding_mode: SubmissionFundingMode::Sponsored,
                        payment_class: Some(plan_params.payment_class()),
                        action_kind: Some(action_kind),
                        chain_namespace: Some(chain_ns),
                    },
                    ValueRefusalRecoveryAction::CorrectInputAndRetry,
                    Some(fresh.signed_intent),
                    "quota_decode_refused",
                ));
            }
            Some(quota)
        }
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => {
            return Err(make_value_refusal_err(
                op,
                PaymasterSubmissionErrorKind::SponsorshipPolicy {
                    fault: PaymasterSponsorshipPolicyFault::QuotaAllowanceExhausted,
                    funding_mode: SubmissionFundingMode::Sponsored,
                    payment_class: Some(plan_params.payment_class()),
                    action_kind: Some(action_kind),
                    chain_namespace: Some(chain_ns),
                },
                ValueRefusalRecoveryAction::CorrectInputAndRetry,
                Some(fresh.signed_intent),
                "quota_slot_mismatch",
            ));
        }
    };

    let dedup_key = match SubmissionDeduplicationKey::from_signed_intent_view(&intent_view) {
        Ok(key) => key,
        Err(_) => {
            return Err(make_value_refusal_err(
                op,
                PaymasterSubmissionErrorKind::SponsorshipPolicy {
                    fault: PaymasterSponsorshipPolicyFault::IntentNonceReplayed,
                    funding_mode: SubmissionFundingMode::Sponsored,
                    payment_class: Some(plan_params.payment_class()),
                    action_kind: Some(action_kind),
                    chain_namespace: Some(chain_ns),
                },
                ValueRefusalRecoveryAction::CorrectInputAndRetry,
                Some(fresh.signed_intent),
                "dedup_key_derivation_refused",
            ));
        }
    };

    Ok(ValidatedFreshInputs {
        signed_intent: fresh.signed_intent,
        intent_view,
        action_kind,
        intent_expires_at,
        decoded_sponsorship,
        quota_allowance,
        dedup_key,
    })
}
