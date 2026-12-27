//! Shared metadata projection, receipt construction, and inner-family wiring validation helpers for [`super::invoke`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, IntentNonce, SignedIntentView,
};
use protocol_products::key_commitment::SignatureSchemeId;
use submission_port::declaration::{
    SubmissionDeduplicationKey, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionOperationKind, SubmissionPlanParameters, SubmissionReceipt,
    SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor, SubmissionReceiptView,
    SubmissionSettlementStatus,
};
use submission_port::error::{SubmissionError, ValueRefusalRecoveryAction};

use crate::error::{
    PaymasterErrorOutcome, PaymasterSponsorshipPolicyFault, PaymasterSubmissionError,
    PaymasterSubmissionErrorKind, TypedPaymasterSubmissionErrorParams,
};
use crate::settings::PaymasterSubmissionSettings;

use super::interface::PaymasterSubmissionAdapterParams;
use super::telemetry::make_pre_effect_err;

pub(super) fn intent_metadata(
    view: &SignedIntentView,
) -> (IntentActionKind, IntentNonce, u64, usize, SignatureSchemeId) {
    match view {
        SignedIntentView::EvmEip712(evm) => (
            evm.action_kind,
            evm.intent_nonce,
            evm.expires_at_unix_seconds,
            evm.call_payload.len(),
            evm.signer_scheme,
        ),
        SignedIntentView::PqNativeMlDsa87(pq) => (
            pq.action_kind,
            pq.intent_nonce,
            pq.expires_at_unix_seconds,
            pq.call_payload.len(),
            pq.signer_scheme,
        ),
    }
}

pub(super) fn build_submission_receipt(
    plan_params: &SubmissionPlanParameters,
    dedup_key: SubmissionDeduplicationKey,
    settlement_status: SubmissionSettlementStatus,
    settlement_tier: SettlementTierIdentifier,
    tx_or_operation_id: [u8; BYTES64_IDENTIFIER_BYTES],
    settled_at_unix_millis: u64,
    sponsorship_units_consumed: u64,
) -> Result<SubmissionReceipt, SubmissionError> {
    let receipt_form = match plan_params.finality_mode() {
        SubmissionFinalityMode::Compensable => {
            SubmissionReceiptFormDescriptor::ProvisionalReservation
        }
        SubmissionFinalityMode::Resumable => SubmissionReceiptFormDescriptor::ConfirmedSettlement,
        SubmissionFinalityMode::Terminal => SubmissionReceiptFormDescriptor::OnChainCommit,
    };
    SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
        form_descriptor: receipt_form,
        view: SubmissionReceiptView {
            identifier: SubmissionIdentifier::Paymaster,
            funding_mode: SubmissionFundingMode::Sponsored,
            finality_mode: plan_params.finality_mode(),
            settlement_status,
            settlement_tier,
            deduplication_key: dedup_key,
            tx_or_operation_id,
            settled_at_unix_millis: settled_at_unix_millis.max(1),
            sponsorship_units_consumed,
        },
    })
    .map_err(|_| {
        make_pre_effect_err(
            plan_params.operation_kind(),
            None,
            "receipt_construction_failed",
        )
    })
}

pub(super) fn nonzero_observed_millis(raw_millis: u64) -> NonZeroU64 {
    NonZeroU64::new(raw_millis).unwrap_or(NonZeroU64::MIN)
}

pub(super) fn validate_inner_family_wiring(
    settings: &PaymasterSubmissionSettings,
    params: &PaymasterSubmissionAdapterParams,
) -> Result<(), PaymasterSubmissionError> {
    let namespaces: &BTreeSet<Caip2ChainNamespace> = settings.accepted_chain_namespaces();
    for &ns in namespaces {
        let cf_ok = params.chain_forms_identifiers.contains_key(&ns);
        let chain_ok = params.chain_identifiers.contains_key(&ns);
        let sig_ok = match ns {
            Caip2ChainNamespace::Eip155 => {
                params
                    .signature_identifiers
                    .contains_key(&SignatureSchemeId::Secp256k1)
                    || params
                        .signature_identifiers
                        .contains_key(&SignatureSchemeId::EcdsaP256)
            }
            Caip2ChainNamespace::ChainPq => params
                .signature_identifiers
                .contains_key(&SignatureSchemeId::MlDsa87),
        };
        if !cf_ok || !chain_ok || !sig_ok {
            return Err(PaymasterSubmissionError::from_typed(
                TypedPaymasterSubmissionErrorParams {
                    operation: SubmissionOperationKind::SubmitIntent,
                    kind: PaymasterSubmissionErrorKind::SponsorshipPolicy {
                        fault: PaymasterSponsorshipPolicyFault::ChainNamespaceUnsupported,
                        funding_mode: SubmissionFundingMode::Sponsored,
                        payment_class: None,
                        action_kind: None,
                        chain_namespace: Some(ns),
                    },
                    outcome: PaymasterErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                        unconsumed_signed_intent: None,
                    },
                },
            ));
        }
    }
    Ok(())
}
