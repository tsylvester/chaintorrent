//! Stateful in-memory [`ISubmissionPort`] test fixture enforcing `X33@v3` replay rejection, monotonic `IntentNonce` floors, realistic virtual clocks, and checked cumulative `QuotaAllowance` spend accounting for [`super::test_stateful_contracts`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalId};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, IntentActionKind, SignedIntentProduct, SignedIntentReceiptParams,
    SignedIntentView,
};
use protocol_products::key_commitment::TlsProfileDescriptorReceiptParams;

use crate::declaration::{
    MIN_QUOTA_ALLOWANCE_UNITS, MIN_SPONSOR_UNITS, QuotaAllowanceReceiptParams, QuotaAllowanceView,
    QuotaDebitParams, SponsorshipEnvelopeReceiptParams, SubmissionDeduplicationKey,
    SubmissionFinalityMode, SubmissionIdentifier, SubmissionMemberDeclaration,
    SubmissionOperationKind, SubmissionReceipt, SubmissionReceiptConstructorParams,
    SubmissionReceiptFormDescriptor, SubmissionReceiptView, SubmissionSettlementStatus,
    SubmissionSlotIdentifier,
};
use crate::error::{
    PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail, SubmissionError,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
};
use crate::port::{
    ISubmissionPort, SubmissionInvocationEnvelope, SubmissionOutput, SubmissionPortFuture,
    SubmissionPortParams, SubmissionPortPayload,
};

pub(super) const MIN_UNEXPIRED_UNIX_SECONDS: u64 = 4_102_444_800_u64;
pub(super) const MAX_UNEXPIRED_UNIX_SECONDS: u64 = 253_402_300_799_u64;
pub(super) const VIRTUAL_NOW_UNIX_SECONDS: u64 = 1_700_000_000_u64;

#[derive(Default)]
struct StatefulLedger {
    seen_dedup_keys: BTreeSet<SubmissionDeduplicationKey>,
    seen_acting_identities: BTreeSet<PrincipalId>,
    observed_nonces: Vec<u64>,
    cumulative_grantee_spend: BTreeMap<(Caip2ChainId, PrincipalId), u64>,
    malformed_sibling_checks_passed: usize,
    sponsorship_checks_passed: usize,
    quota_checks_passed: usize,
}

pub(super) struct StatefulTestSubmissionAdapter {
    declaration: SubmissionMemberDeclaration,
    inject_sibling_pre_effect_failure: bool,
    ledger: Mutex<StatefulLedger>,
}

impl StatefulTestSubmissionAdapter {
    pub(super) fn new(
        declaration: SubmissionMemberDeclaration,
        inject_sibling_pre_effect_failure: bool,
    ) -> Self {
        Self {
            declaration,
            inject_sibling_pre_effect_failure,
            ledger: Mutex::new(StatefulLedger::default()),
        }
    }

    pub(super) fn snapshot_identities_and_reset_nonces(&self) -> (BTreeSet<PrincipalId>, Vec<u64>) {
        let mut guard = self.ledger.lock().unwrap_or_else(PoisonError::into_inner);
        let identities = guard.seen_acting_identities.clone();
        let nonces = std::mem::take(&mut guard.observed_nonces);
        (identities, nonces)
    }

    pub(super) fn stats(&self) -> (usize, usize, usize) {
        let guard = self.ledger.lock().unwrap_or_else(PoisonError::into_inner);
        (
            guard.malformed_sibling_checks_passed,
            guard.sponsorship_checks_passed,
            guard.quota_checks_passed,
        )
    }
}

fn ready_pre_effect_err<'a>(
    disposition: PreEffectSubmissionDisposition,
    identifier: SubmissionIdentifier,
    slot: SubmissionSlotIdentifier,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> SubmissionPortFuture<'a> {
    let err = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
        refusal: TypedSubmissionRefusal::PreEffect {
            disposition,
            identifier: Some(identifier),
            detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal { slot },
            unconsumed_signed_intent,
        },
    });
    Box::pin(async move { Err(err) })
}

fn timestamp_in_contract_range(ts: u64) -> bool {
    (MIN_UNEXPIRED_UNIX_SECONDS..=MAX_UNEXPIRED_UNIX_SECONDS).contains(&ts)
        && ts > VIRTUAL_NOW_UNIX_SECONDS
}

fn intent_action_kind(view: &SignedIntentView) -> IntentActionKind {
    match view {
        SignedIntentView::EvmEip712(v) => v.action_kind,
        SignedIntentView::PqNativeMlDsa87(v) => v.action_kind,
    }
}

fn check_intent_view_stateful(view: &SignedIntentView) -> bool {
    match view {
        SignedIntentView::EvmEip712(evm) => {
            evm.acting_identity != evm.target_contract
                && timestamp_in_contract_range(evm.expires_at_unix_seconds)
        }
        SignedIntentView::PqNativeMlDsa87(pq) => {
            pq.acting_identity != pq.target_contract
                && timestamp_in_contract_range(pq.expires_at_unix_seconds)
        }
    }
}

fn quota_remaining_units(view: &QuotaAllowanceView) -> u64 {
    match view {
        QuotaAllowanceView::PeriodicWindow(v) => v.remaining_units,
        QuotaAllowanceView::AllowedActions(v) => v.remaining_units,
        QuotaAllowanceView::PeriodicAllowedActions(v) => v.remaining_units,
    }
}

fn check_quota_view_stateful(
    view: &QuotaAllowanceView,
    required_units: u64,
    expected_grantee: Option<&PrincipalId>,
) -> bool {
    let (grantee, total_limit, remaining, expires_at, window) = match view {
        QuotaAllowanceView::PeriodicWindow(v) => (
            &v.grantee_principal,
            v.total_spend_limit_units,
            v.remaining_units,
            v.expires_at_unix_seconds,
            Some(v.periodic_window),
        ),
        QuotaAllowanceView::AllowedActions(v) => (
            &v.grantee_principal,
            v.total_spend_limit_units,
            v.remaining_units,
            v.expires_at_unix_seconds,
            None,
        ),
        QuotaAllowanceView::PeriodicAllowedActions(v) => (
            &v.grantee_principal,
            v.total_spend_limit_units,
            v.remaining_units,
            v.expires_at_unix_seconds,
            Some(v.periodic_window),
        ),
    };
    let base_ok = expected_grantee.is_none_or(|g| grantee == g)
        && total_limit >= required_units
        && remaining >= required_units
        && timestamp_in_contract_range(expires_at);
    let window_ok = window.is_none_or(|w| {
        w.period_spend_limit_units >= required_units
            && w.period_remaining_units >= required_units
            && timestamp_in_contract_range(w.period_reset_at_unix_seconds)
            && expires_at >= w.period_reset_at_unix_seconds
            && w.period_reset_at_unix_seconds
                .checked_add(w.period_duration_seconds)
                .is_some()
    });
    base_ok && window_ok
}

fn build_stateful_receipt(
    identifier: SubmissionIdentifier,
    params: &SubmissionPortParams,
    dedup: SubmissionDeduplicationKey,
) -> SubmissionOutput {
    let (form_descriptor, settlement_status) = match params.plan_params.finality_mode() {
        SubmissionFinalityMode::Terminal => (
            SubmissionReceiptFormDescriptor::OnChainCommit,
            SubmissionSettlementStatus::BroadcastCommitted,
        ),
        SubmissionFinalityMode::Resumable => (
            SubmissionReceiptFormDescriptor::ConfirmedSettlement,
            SubmissionSettlementStatus::ConfirmedAtTier,
        ),
        SubmissionFinalityMode::Compensable => (
            SubmissionReceiptFormDescriptor::ProvisionalReservation,
            match params.plan_params.operation_kind() {
                SubmissionOperationKind::CompensateProvisional => {
                    SubmissionSettlementStatus::Compensated
                }
                SubmissionOperationKind::FinalizeProvisional => {
                    SubmissionSettlementStatus::Finalized
                }
                SubmissionOperationKind::SubmitIntent | SubmissionOperationKind::QueryReceipt => {
                    SubmissionSettlementStatus::ProvisionalReserved
                }
            },
        ),
    };
    let units = if params.plan_params.funding_mode().is_sponsored() {
        params.plan_params.max_sponsor_units()
    } else {
        0
    };
    let receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
        form_descriptor,
        view: SubmissionReceiptView {
            identifier,
            funding_mode: params.plan_params.funding_mode(),
            finality_mode: params.plan_params.finality_mode(),
            settlement_status,
            settlement_tier: params.plan_params.minimum_confirmation_tier(),
            deduplication_key: dedup,
            tx_or_operation_id: [0x9A_u8; BYTES64_IDENTIFIER_BYTES],
            settled_at_unix_millis: VIRTUAL_NOW_UNIX_SECONDS.saturating_mul(1_000),
            sponsorship_units_consumed: units,
        },
    })
    .expect("stateful test adapter builds valid SubmissionReceipt");
    SubmissionOutput::Receipt(receipt)
}

impl StatefulTestSubmissionAdapter {
    fn record_key_in_ledger(ledger: &mut StatefulLedger, key: &SubmissionDeduplicationKey) -> bool {
        let nonce = key.intent_nonce().counter();
        if ledger
            .observed_nonces
            .last()
            .is_some_and(|&prev| nonce <= prev)
            || !ledger.seen_dedup_keys.insert(key.clone())
            || !ledger
                .seen_acting_identities
                .insert(key.acting_identity().clone())
        {
            return false;
        }
        ledger.observed_nonces.push(nonce);
        true
    }
}

impl ISubmissionPort for StatefulTestSubmissionAdapter {
    fn invoke<'a>(
        &'a self,
        params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        let id = self.declaration.identifier();
        let required_sponsor = params
            .plan_params
            .max_sponsor_units()
            .max(MIN_SPONSOR_UNITS);
        let required_quota = params
            .plan_params
            .max_sponsor_units()
            .max(MIN_QUOTA_ALLOWANCE_UNITS);

        match payload.envelope {
            SubmissionInvocationEnvelope::Fresh(fresh) => {
                let decoded_intent =
                    fresh
                        .signed_intent
                        .decode_receipt(SignedIntentReceiptParams {
                            accepted_form: params.plan_params.signed_intent_form(),
                        });
                let decoded_tls =
                    fresh
                        .tls_profile
                        .decode_receipt(TlsProfileDescriptorReceiptParams {
                            accepted_form: params.plan_params.tls_profile_form(),
                        });
                let decoded_sponsorship = match (
                    fresh.sponsorship_envelope.as_ref(),
                    params.plan_params.sponsorship_envelope_form(),
                ) {
                    (Some(env), Some(form)) => {
                        Some(env.decode_receipt(SponsorshipEnvelopeReceiptParams {
                            accepted_form: form,
                        }))
                    }
                    _ => None,
                };
                let decoded_quota = match (
                    fresh.quota_allowance.as_ref(),
                    params.plan_params.quota_allowance_form(),
                ) {
                    (Some(quota), Some(form)) => Some((
                        quota,
                        quota.decode_receipt(QuotaAllowanceReceiptParams {
                            accepted_form: form,
                        }),
                    )),
                    _ => None,
                };

                let mut malformed_slot: Option<SubmissionSlotIdentifier> = None;
                let valid_dedup = match &decoded_intent {
                    Ok(view) => {
                        if !check_intent_view_stateful(view) {
                            return ready_pre_effect_err(
                                PreEffectSubmissionDisposition::PreEffectFailure,
                                id,
                                SubmissionSlotIdentifier::SignedIntent,
                                Some(fresh.signed_intent),
                            );
                        }
                        match SubmissionDeduplicationKey::from_signed_intent_view(view) {
                            Ok(key) => Some((key, intent_action_kind(view))),
                            Err(_) => {
                                malformed_slot = Some(SubmissionSlotIdentifier::SignedIntent);
                                None
                            }
                        }
                    }
                    Err(_) => {
                        malformed_slot = Some(SubmissionSlotIdentifier::SignedIntent);
                        None
                    }
                };
                if decoded_tls.is_err() && malformed_slot.is_none() {
                    malformed_slot = Some(SubmissionSlotIdentifier::TlsProfile);
                }
                if let Some(sp_res) = &decoded_sponsorship {
                    match sp_res {
                        Ok(sp_view) => {
                            let sponsor_ok =
                                timestamp_in_contract_range(sp_view.valid_until_unix_seconds)
                                    && sp_view.max_sponsor_units == required_sponsor
                                    && valid_dedup.as_ref().is_none_or(|(key, _)| {
                                        &sp_view.beneficiary_principal == key.acting_identity()
                                            && sp_view.intent_nonce == key.intent_nonce()
                                            && sp_view.unsigned_intent_digest
                                                == *key.unsigned_intent_commitment()
                                    });
                            if !sponsor_ok {
                                return ready_pre_effect_err(
                                    PreEffectSubmissionDisposition::PreEffectFailure,
                                    id,
                                    SubmissionSlotIdentifier::SponsorshipEnvelope,
                                    Some(fresh.signed_intent),
                                );
                            }
                        }
                        Err(_) if malformed_slot.is_none() => {
                            malformed_slot = Some(SubmissionSlotIdentifier::SponsorshipEnvelope);
                        }
                        Err(_) => {}
                    }
                }
                if let Some((quota_prod, q_res)) = &decoded_quota {
                    match q_res {
                        Ok(q_view) => {
                            let grantee = valid_dedup.as_ref().map(|(k, _)| k.acting_identity());
                            let debit_ok = valid_dedup.as_ref().is_none_or(|(_, action_kind)| {
                                quota_prod
                                    .checked_debit(QuotaDebitParams {
                                        action_kind: *action_kind,
                                        units: required_quota,
                                        now_unix_seconds: VIRTUAL_NOW_UNIX_SECONDS,
                                    })
                                    .is_ok()
                            });
                            if !check_quota_view_stateful(q_view, required_quota, grantee)
                                || !debit_ok
                            {
                                return ready_pre_effect_err(
                                    PreEffectSubmissionDisposition::PreEffectFailure,
                                    id,
                                    SubmissionSlotIdentifier::QuotaAllowance,
                                    Some(fresh.signed_intent),
                                );
                            }
                        }
                        Err(_) if malformed_slot.is_none() => {
                            malformed_slot = Some(SubmissionSlotIdentifier::QuotaAllowance);
                        }
                        Err(_) => {}
                    }
                }

                let mut guard = self.ledger.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some((key, _)) = &valid_dedup
                    && !Self::record_key_in_ledger(&mut guard, key)
                {
                    return ready_pre_effect_err(
                        PreEffectSubmissionDisposition::PreEffectFailure,
                        id,
                        SubmissionSlotIdentifier::SignedIntent,
                        Some(fresh.signed_intent),
                    );
                }

                if let Some(slot) = malformed_slot {
                    guard.malformed_sibling_checks_passed =
                        guard.malformed_sibling_checks_passed.saturating_add(1);
                    let disposition = if self.inject_sibling_pre_effect_failure {
                        PreEffectSubmissionDisposition::PreEffectFailure
                    } else {
                        PreEffectSubmissionDisposition::ValueRefusal
                    };
                    return ready_pre_effect_err(disposition, id, slot, Some(fresh.signed_intent));
                }

                if decoded_sponsorship.is_some() {
                    guard.sponsorship_checks_passed =
                        guard.sponsorship_checks_passed.saturating_add(1);
                }
                if let Some((_, Ok(q_view))) = &decoded_quota
                    && let Some((key, _)) = &valid_dedup
                {
                    let spend_key = (
                        params.plan_params.target_chain_id().clone(),
                        key.acting_identity().clone(),
                    );
                    let spent = guard
                        .cumulative_grantee_spend
                        .entry(spend_key)
                        .or_insert(0_u64);
                    let limit = quota_remaining_units(q_view);
                    let Some(new_total) = spent.checked_add(required_quota).filter(|&v| v <= limit)
                    else {
                        return ready_pre_effect_err(
                            PreEffectSubmissionDisposition::PreEffectFailure,
                            id,
                            SubmissionSlotIdentifier::QuotaAllowance,
                            Some(fresh.signed_intent),
                        );
                    };
                    *spent = new_total;
                    guard.quota_checks_passed = guard.quota_checks_passed.saturating_add(1);
                }
                drop(guard);

                let (dedup, _) = valid_dedup.expect("no malformed slot implies valid dedup");
                let out = build_stateful_receipt(id, &params, dedup);
                Box::pin(async move { Ok(out) })
            }
            SubmissionInvocationEnvelope::ResumeByKey(keyed) => {
                let mut guard = self.ledger.lock().unwrap_or_else(PoisonError::into_inner);
                if !Self::record_key_in_ledger(&mut guard, &keyed.deduplication_key) {
                    return ready_pre_effect_err(
                        PreEffectSubmissionDisposition::PreEffectFailure,
                        id,
                        SubmissionSlotIdentifier::SignedIntent,
                        None,
                    );
                }
                if keyed
                    .tls_profile
                    .decode_receipt(TlsProfileDescriptorReceiptParams {
                        accepted_form: params.plan_params.tls_profile_form(),
                    })
                    .is_err()
                {
                    guard.malformed_sibling_checks_passed =
                        guard.malformed_sibling_checks_passed.saturating_add(1);
                    return ready_pre_effect_err(
                        PreEffectSubmissionDisposition::ValueRefusal,
                        id,
                        SubmissionSlotIdentifier::TlsProfile,
                        None,
                    );
                }
                drop(guard);
                let out = build_stateful_receipt(id, &params, keyed.deduplication_key);
                Box::pin(async move { Ok(out) })
            }
        }
    }
}
