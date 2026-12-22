//! `SubmitIntent` execution, explicit-`IntentNonce` replay/stale enforcement, checked sponsorship/quota accounting, and canonical receipt encoding for [`super::SubmissionPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};

use crate::declaration::{
    QuotaDebitParams, SubmissionDeduplicationKey, SubmissionFinalityMode,
    SubmissionFingerprintParams, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionOperationKind, SubmissionReceipt, SubmissionReceiptConstructorParams,
    SubmissionReceiptFormDescriptor, SubmissionReceiptView, SubmissionSettlementStatus,
};
use crate::error::{
    AmbiguousInFlightRecoveryAction, PreEffectSubmissionDisposition,
    PreEffectSubmissionRefusalDetail, SettledPostEffectRecoveryAction,
    SponsoredSubmissionFundingMode, SubmissionError, SubmissionMemberErrorOutcome,
    TypedSubmissionMemberErrorParams, TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
    ValueRefusalRecoveryAction,
};
use crate::port::{SubmissionOutput, SubmissionPortParams, SubmissionPortReturn};

use super::interface::{
    SUBSTITUTE_TX_ID_DIGEST_KEY, SubmissionConfirmationMode, SubmissionPortSubstitute,
    SubmissionSubstituteMemberError, SubmissionSubstituteState,
};
use super::interface_substitute::{StoredSubmissionEntry, StoredSubmissionRecord, SubstituteState};
use super::invoke_telemetry::emit_setting_event;
use super::invoke_validate::{
    ValidatedInvokeContext, extract_quota_remaining, make_pre_effect_refusal,
};

pub(super) fn derive_deterministic_tx_id(
    deduplication_key: &SubmissionDeduplicationKey,
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    match deduplication_key.input_fingerprint(SubmissionFingerprintParams {
        digest_key: SUBSTITUTE_TX_ID_DIGEST_KEY,
    }) {
        Ok(fp) => *fp.as_bytes(),
        Err(_) => [0xA5_u8; BYTES64_IDENTIFIER_BYTES],
    }
}

pub(super) fn encode_receipt_from_record(
    identifier: SubmissionIdentifier,
    funding_mode: SubmissionFundingMode,
    deduplication_key: SubmissionDeduplicationKey,
    record: &StoredSubmissionRecord,
) -> Result<SubmissionReceipt, SubmissionError> {
    SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
        form_descriptor: record.form_descriptor,
        view: SubmissionReceiptView {
            identifier,
            funding_mode,
            finality_mode: record.finality_mode,
            settlement_status: record.settlement_status,
            settlement_tier: record.settlement_tier,
            deduplication_key,
            tx_or_operation_id: record.tx_or_operation_id,
            settled_at_unix_millis: record.settled_at_unix_millis,
            sponsorship_units_consumed: record.sponsorship_units_consumed,
        },
    })
    .map_err(|err| {
        make_pre_effect_refusal(
            identifier,
            PreEffectSubmissionDisposition::PreEffectFailure,
            PreEffectSubmissionRefusalDetail::DeclarationValidation(Box::new(err)),
            None,
        )
    })
}

pub(super) fn build_replayed_failure_error(
    identifier: SubmissionIdentifier,
    record_version: SettlementOutcomeRecordVersion,
    fencing_token: FencingToken,
    observation: &ObservedServiceSettlement,
) -> SubmissionError {
    match ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
        record_version,
        fencing_token,
        settled_at_unix_millis: observation.observed_at_unix_millis(),
        observation: observation.clone(),
    }) {
        Ok(outcome) => SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::ReplayedFailure {
                identifier: Some(identifier),
                outcome: Box::new(outcome),
            },
        }),
        Err(_) => SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier,
            member_source: Box::new(SubmissionSubstituteMemberError::OnChainExecutionReverted {
                operation_kind: SubmissionOperationKind::SubmitIntent,
            }),
            outcome: SubmissionMemberErrorOutcome::SettledPostEffectFailure {
                recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
            },
        }),
    }
}

impl SubmissionPortSubstitute {
    pub(super) fn execute_submit_intent(
        &self,
        guard: &mut SubstituteState,
        params: &SubmissionPortParams,
        fencing_token: Option<FencingToken>,
        ctx: ValidatedInvokeContext,
    ) -> SubmissionPortReturn {
        let identifier = self.declaration.identifier();
        let funding_mode = self.declaration.funding_mode();
        let record_version = self
            .declaration
            .emitted_outcome_record_versions()
            .first()
            .copied()
            .unwrap_or(SettlementOutcomeRecordVersion::V1);
        let token = fencing_token.unwrap_or_else(FencingToken::initial);
        let is_resume_by_key = ctx.unconsumed_signed_intent.is_none();

        if is_resume_by_key && let Some(existing) = guard.submissions.get(&ctx.deduplication_key) {
            return match existing {
                StoredSubmissionEntry::Positive(record) => {
                    let receipt = encode_receipt_from_record(
                        identifier,
                        funding_mode,
                        ctx.deduplication_key,
                        record,
                    )?;
                    Ok(SubmissionOutput::Receipt(receipt))
                }
                StoredSubmissionEntry::ObservedRefusal(obs) => Err(build_replayed_failure_error(
                    identifier,
                    record_version,
                    token,
                    obs,
                )),
            };
        }

        let scope_key = (
            ctx.deduplication_key.chain_id().clone(),
            ctx.deduplication_key.acting_identity().clone(),
        );
        let intent_nonce = ctx.deduplication_key.intent_nonce();
        if let Some(existing_dedup) = guard
            .consumed_nonces
            .get(&scope_key)
            .and_then(|nonces| nonces.get(&intent_nonce))
        {
            let same_deduplication_key = existing_dedup == &ctx.deduplication_key;
            return Err(SubmissionError::from_typed_member_source(
                TypedSubmissionMemberErrorParams {
                    identifier,
                    member_source: Box::new(
                        SubmissionSubstituteMemberError::IntentNonceReplayRefused {
                            intent_nonce,
                            same_deduplication_key,
                        },
                    ),
                    outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                        unconsumed_signed_intent: ctx.unconsumed_signed_intent,
                    },
                },
            ));
        }
        if self.enforce_monotonic_nonce_floor
            && let Some(&highest_consumed_nonce) = guard.highest_consumed_nonce.get(&scope_key)
            && highest_consumed_nonce.counter() >= intent_nonce.counter()
        {
            return Err(SubmissionError::from_typed_member_source(
                TypedSubmissionMemberErrorParams {
                    identifier,
                    member_source: Box::new(
                        SubmissionSubstituteMemberError::StaleIntentNonceRefused {
                            presented_nonce: intent_nonce,
                            highest_consumed_nonce,
                        },
                    ),
                    outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                        unconsumed_signed_intent: ctx.unconsumed_signed_intent,
                    },
                },
            ));
        }

        let (updated_budget, updated_grantee_spent, units_consumed) = match funding_mode {
            SubmissionFundingMode::SelfFunded => {
                (guard.remaining_sponsor_budget_units, None, 0_u64)
            }
            SubmissionFundingMode::Sponsored => {
                let cost = self.units_per_sponsored_submission;
                let now_unix_seconds = guard.current_unix_millis.get().checked_div(1_000);
                let pool_after = guard.remaining_sponsor_budget_units.checked_sub(cost);
                let sponsorship_ok = match (&ctx.sponsorship_view, now_unix_seconds) {
                    (Some(sp), Some(now_secs)) => {
                        sp.valid_until_unix_seconds > now_secs && sp.max_sponsor_units >= cost
                    }
                    (None, Some(_)) => true,
                    (_, None) => false,
                };
                let (quota_ok, next_grantee_spent) = match (&ctx.quota, now_unix_seconds) {
                    (Some((allowance, view)), Some(now_secs)) => {
                        let debit_ok = allowance
                            .checked_debit(QuotaDebitParams {
                                action_kind: ctx.deduplication_key.action_kind(),
                                units: cost,
                                now_unix_seconds: now_secs,
                            })
                            .is_ok();
                        let prev_spent = guard
                            .grantee_spent_units
                            .get(&scope_key)
                            .copied()
                            .unwrap_or(0);
                        let next_spent = prev_spent.checked_add(cost);
                        let rem = extract_quota_remaining(view);
                        match next_spent {
                            Some(spent) if debit_ok && spent <= rem => (true, Some(spent)),
                            _ => (false, None),
                        }
                    }
                    (None, Some(_)) => (true, None),
                    (_, None) => (false, None),
                };
                if guard.active_state == SubmissionSubstituteState::SponsorPoolDepleted
                    || cost > params.plan_params.max_sponsor_units()
                    || pool_after.is_none()
                    || !sponsorship_ok
                    || !quota_ok
                {
                    emit_setting_event("declaration.max_sponsor_units", identifier);
                    emit_setting_event("submission_plan_params.max_sponsor_units", identifier);
                    return Err(make_pre_effect_refusal(
                        identifier,
                        PreEffectSubmissionDisposition::PreEffectFailure,
                        PreEffectSubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
                            funding_mode: SponsoredSubmissionFundingMode::Sponsored,
                        },
                        ctx.unconsumed_signed_intent,
                    ));
                }
                let next_budget = pool_after.unwrap_or(0);
                (next_budget, next_grantee_spent, cost)
            }
        };

        // Effect point: drop any move-only SignedIntentProduct and commit nonce + budget updates.
        drop(ctx.unconsumed_signed_intent);
        guard
            .consumed_nonces
            .entry(scope_key.clone())
            .or_default()
            .insert(intent_nonce, ctx.deduplication_key.clone());
        match guard.highest_consumed_nonce.get(&scope_key) {
            Some(&prev) if prev.counter() >= intent_nonce.counter() => {}
            _ => {
                guard
                    .highest_consumed_nonce
                    .insert(scope_key.clone(), intent_nonce);
            }
        }
        guard.remaining_sponsor_budget_units = updated_budget;
        if let Some(next_spent) = updated_grantee_spent {
            guard.grantee_spent_units.insert(scope_key, next_spent);
        }

        let now_millis = guard.current_unix_millis.get();
        let tx_or_operation_id = derive_deterministic_tx_id(&ctx.deduplication_key);
        let finality = params.plan_params.finality_mode();
        let min_tier = params.plan_params.minimum_confirmation_tier();

        match guard.active_state {
            SubmissionSubstituteState::SettledPostEffectRevert => {
                let fact_bytes = ctx
                    .deduplication_key
                    .encode_canonical()
                    .unwrap_or_else(|_| b"reverted".to_vec());
                if let Ok(observation) =
                    ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                        fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                        observed_at_unix_millis: now_millis,
                        observed_fact_bytes: fact_bytes,
                    })
                {
                    guard.submissions.insert(
                        ctx.deduplication_key,
                        StoredSubmissionEntry::ObservedRefusal(Box::new(observation)),
                    );
                }
                Err(SubmissionError::from_typed_member_source(
                    TypedSubmissionMemberErrorParams {
                        identifier,
                        member_source: Box::new(
                            SubmissionSubstituteMemberError::OnChainExecutionReverted {
                                operation_kind: SubmissionOperationKind::SubmitIntent,
                            },
                        ),
                        outcome: SubmissionMemberErrorOutcome::SettledPostEffectFailure {
                            recovery_action:
                                SettledPostEffectRecoveryAction::InspectObservedSettlement,
                        },
                    },
                ))
            }
            SubmissionSubstituteState::AmbiguousBroadcastInFlight => {
                let (form_descriptor, settlement_status, settlement_tier) = match finality {
                    SubmissionFinalityMode::Compensable => (
                        SubmissionReceiptFormDescriptor::ProvisionalReservation,
                        SubmissionSettlementStatus::ProvisionalReserved,
                        min_tier,
                    ),
                    SubmissionFinalityMode::Terminal | SubmissionFinalityMode::Resumable => (
                        SubmissionReceiptFormDescriptor::OnChainCommit,
                        SubmissionSettlementStatus::BroadcastCommitted,
                        SettlementTierIdentifier::Included,
                    ),
                };
                guard.submissions.insert(
                    ctx.deduplication_key,
                    StoredSubmissionEntry::Positive(Box::new(StoredSubmissionRecord {
                        form_descriptor,
                        finality_mode: finality,
                        settlement_status,
                        settlement_tier,
                        observed_tier: None,
                        tx_or_operation_id,
                        submitted_at_unix_millis: now_millis,
                        settled_at_unix_millis: now_millis,
                        sponsorship_units_consumed: units_consumed,
                    })),
                );
                Err(SubmissionError::from_typed_member_source(
                    TypedSubmissionMemberErrorParams {
                        identifier,
                        member_source: Box::new(
                            SubmissionSubstituteMemberError::BroadcastOutcomeAmbiguous {
                                operation_kind: SubmissionOperationKind::SubmitIntent,
                            },
                        ),
                        outcome: SubmissionMemberErrorOutcome::AmbiguousInFlightFailure {
                            recovery_action:
                                AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
                        },
                    },
                ))
            }
            SubmissionSubstituteState::Healthy
            | SubmissionSubstituteState::SponsorPoolDepleted
            | SubmissionSubstituteState::PreEffectUnavailable
            | SubmissionSubstituteState::PreEffectPolicyRejected
            | SubmissionSubstituteState::DeadlineElapsedBeforeEffect => {
                let (form_descriptor, settlement_status, settlement_tier, observed_tier) =
                    match finality {
                        SubmissionFinalityMode::Compensable => {
                            let obs_tier = match guard.confirmation_mode {
                                SubmissionConfirmationMode::ImmediateAtRequestedTier => {
                                    Some(min_tier)
                                }
                                SubmissionConfirmationMode::PendingUntilAdvanced => None,
                            };
                            (
                                SubmissionReceiptFormDescriptor::ProvisionalReservation,
                                SubmissionSettlementStatus::ProvisionalReserved,
                                min_tier,
                                obs_tier,
                            )
                        }
                        SubmissionFinalityMode::Terminal | SubmissionFinalityMode::Resumable => {
                            match guard.confirmation_mode {
                                SubmissionConfirmationMode::ImmediateAtRequestedTier => (
                                    SubmissionReceiptFormDescriptor::OnChainCommit,
                                    SubmissionSettlementStatus::ConfirmedAtTier,
                                    min_tier,
                                    Some(min_tier),
                                ),
                                SubmissionConfirmationMode::PendingUntilAdvanced => (
                                    SubmissionReceiptFormDescriptor::OnChainCommit,
                                    SubmissionSettlementStatus::BroadcastCommitted,
                                    SettlementTierIdentifier::Included,
                                    None,
                                ),
                            }
                        }
                    };
                let record = StoredSubmissionRecord {
                    form_descriptor,
                    finality_mode: finality,
                    settlement_status,
                    settlement_tier,
                    observed_tier,
                    tx_or_operation_id,
                    submitted_at_unix_millis: now_millis,
                    settled_at_unix_millis: now_millis,
                    sponsorship_units_consumed: units_consumed,
                };
                let receipt = encode_receipt_from_record(
                    identifier,
                    funding_mode,
                    ctx.deduplication_key.clone(),
                    &record,
                )?;
                guard.submissions.insert(
                    ctx.deduplication_key,
                    StoredSubmissionEntry::Positive(Box::new(record)),
                );
                Ok(SubmissionOutput::Receipt(receipt))
            }
        }
    }
}
