//! `Fresh` `SubmitIntent` execution pipeline for [`super::PaymasterSubmissionAdapter`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use idempotency_store_port::port::{IdempotencyStoreOutput, StageLeaseAcquisitionDecision};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use submission_port::declaration::{
    MIN_SPONSOR_UNITS, QuotaActionCheckParams, QuotaDebitParams, SubmissionFundingMode,
    SubmissionPlanParameters, SubmissionReceiptFormDescriptor, SubmissionSettlementStatus,
};
use submission_port::error::{
    PreEffectRecoveryAction, SubmissionError, ValueRefusalRecoveryAction,
};
use submission_port::port::{SubmissionFreshInput, SubmissionOutput};

use crate::error::{
    PaymasterErrorOutcome, PaymasterSponsorshipPolicyFault, PaymasterSubmissionError,
    PaymasterSubmissionErrorKind, TypedPaymasterSubmissionErrorParams,
};

use super::chain_calls::check_chain_account_nonce_state;
use super::custody::{
    DecodedReplayOutcome, acquire_custody_lease, decode_replayed_outcome,
    make_replayed_failure_error, settle_receipt_in_store,
};
use super::inner_calls::{extract_transcript_via_chain_forms, read_wall_clock_millis};
use super::interface::PaymasterSubmissionAdapter;
use super::invoke_fresh_validation::validate_fresh_inputs;
use super::invoke_helpers::build_submission_receipt;
use super::ledger::LedgerAdmissionRefusal;
use super::signature_calls::verify_intent_and_sponsor_signatures;
use super::telemetry::{
    emit_bound_reached_event, emit_error_event, emit_outcome_event, make_ambiguous_wire_err,
    make_pre_effect_err, make_value_refusal_err,
};
use super::wire_decode::encode_paymaster_wire_request;

impl PaymasterSubmissionAdapter {
    pub(super) async fn handle_fresh_submit(
        &self,
        plan_params: SubmissionPlanParameters,
        exec_key: ExecutionStageIdempotencyKey,
        provided_fingerprint: Option<InputFingerprint>,
        fresh: SubmissionFreshInput,
    ) -> Result<SubmissionOutput, SubmissionError> {
        let payload_stage_key = exec_key.into_stage_idempotency_key();
        let op = plan_params.operation_kind();
        let chain_ns = plan_params.target_chain_id().namespace();

        let validated = validate_fresh_inputs(self, &plan_params, fresh)?;
        let action_kind = validated.action_kind;
        let dedup_key = validated.dedup_key;

        let (now_unix_millis, recovered_intent) =
            read_wall_clock_millis(self, op, payload_stage_key, Some(validated.signed_intent))?;
        let Some(signed_intent) = recovered_intent else {
            return Err(make_pre_effect_err(op, None, "intent_missing_after_clock"));
        };
        let now_unix_seconds = now_unix_millis / 1_000_u64;

        if validated.intent_expires_at <= now_unix_seconds {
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
                Some(signed_intent),
                "signed_intent_expired",
            ));
        }

        if let Some((_, ref sponsorship_view)) = validated.decoded_sponsorship
            && sponsorship_view.valid_until_unix_seconds <= now_unix_seconds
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
                Some(signed_intent),
                "sponsorship_expired",
            ));
        }

        let signed_intent = extract_transcript_via_chain_forms(
            self,
            op,
            payload_stage_key,
            &plan_params,
            signed_intent,
        )?;

        let sponsorship_ref = validated
            .decoded_sponsorship
            .as_ref()
            .map(|(form, view)| (*form, view));
        let signed_intent = verify_intent_and_sponsor_signatures(
            self,
            op,
            exec_key,
            &validated.intent_view,
            sponsorship_ref,
            signed_intent,
        )
        .await?;

        let signed_intent = check_chain_account_nonce_state(
            self,
            op,
            payload_stage_key,
            &plan_params,
            &dedup_key,
            now_unix_millis,
            signed_intent,
        )
        .await?;

        let requested_units = validated
            .decoded_sponsorship
            .as_ref()
            .map_or(plan_params.max_sponsor_units(), |(_, s)| {
                plan_params.max_sponsor_units().min(s.max_sponsor_units)
            })
            .max(MIN_SPONSOR_UNITS);

        if let Some(ref quota) = validated.quota_allowance {
            let action_admitted = quota
                .admits_action(QuotaActionCheckParams { action_kind })
                .unwrap_or(false);
            let debit_ok = action_admitted
                && quota
                    .checked_debit(QuotaDebitParams {
                        action_kind,
                        units: requested_units,
                        now_unix_seconds,
                    })
                    .is_ok();
            if !debit_ok {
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
                    Some(signed_intent),
                    "quota_allowance_exhausted",
                ));
            }
        }

        let reservation = {
            let Ok(mut guard) = self.ledger.lock() else {
                return Err(make_pre_effect_err(
                    op,
                    Some(signed_intent),
                    "ledger_lock_poisoned",
                ));
            };
            guard.try_reserve(
                &self.settings.liability_bounds(),
                &dedup_key,
                requested_units,
                now_unix_seconds,
            )
        };
        let reservation_token = match reservation {
            Ok(token) => token,
            Err(LedgerAdmissionRefusal::LiabilityBoundExceeded { governing_key }) => {
                emit_bound_reached_event(governing_key);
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
                    Some(signed_intent),
                    "sponsor_budget_exceeded",
                ));
            }
            Err(LedgerAdmissionRefusal::IntentNonceReplayed) => {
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
                    Some(signed_intent),
                    "intent_nonce_replayed",
                ));
            }
        };

        let (store_out, composite_fp) = match acquire_custody_lease(
            self,
            op,
            payload_stage_key,
            now_unix_millis,
            &dedup_key,
            provided_fingerprint,
            signed_intent,
        )
        .await
        {
            Ok(pair) => pair,
            Err(err) => {
                if let Ok(mut guard) = self.ledger.lock() {
                    guard.rollback_reservation(&reservation_token);
                }
                return Err(err);
            }
        };

        let active_fence = match store_out {
            IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
                StageLeaseAcquisitionDecision::SettledReplay(replay) => {
                    if let Ok(mut guard) = self.ledger.lock() {
                        guard.rollback_reservation(&reservation_token);
                    }
                    match decode_replayed_outcome(
                        &replay.outcome_record,
                        dedup_key.clone(),
                        SubmissionReceiptFormDescriptor::ProvisionalReservation,
                    ) {
                        Some(DecodedReplayOutcome::Receipt(receipt)) => {
                            emit_outcome_event("receipt");
                            return Ok(SubmissionOutput::Receipt(receipt));
                        }
                        Some(DecodedReplayOutcome::ReplayedFailure(observed)) => {
                            return Err(make_replayed_failure_error(observed));
                        }
                        None => {
                            return Err(make_pre_effect_err(op, None, "replayed_receipt_corrupt"));
                        }
                    }
                }
            },
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
                if let Ok(mut guard) = self.ledger.lock() {
                    guard.rollback_reservation(&reservation_token);
                }
                return Err(make_pre_effect_err(op, None, "unexpected_store_output"));
            }
        };

        let Some(request_body) = encode_paymaster_wire_request(op, &dedup_key, requested_units)
        else {
            if let Ok(mut guard) = self.ledger.lock() {
                guard.rollback_reservation(&reservation_token);
            }
            return Err(make_pre_effect_err(op, None, "wire_request_encode_failed"));
        };

        let wire_response = match self
            .execute_with_retries(payload_stage_key, op, chain_ns, &request_body)
            .await
        {
            Ok(resp) => resp,
            Err(failure) => {
                if !failure.after_broadcast {
                    if let Ok(mut guard) = self.ledger.lock() {
                        guard.rollback_reservation(&reservation_token);
                    }
                    let err =
                        PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
                            operation: op,
                            kind: PaymasterSubmissionErrorKind::WireTransport {
                                fault: failure.fault,
                                http_status: failure.http_status,
                                response_bytes: failure.response_bytes,
                            },
                            outcome: PaymasterErrorOutcome::PreEffectFailure {
                                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                                unconsumed_signed_intent: None,
                            },
                        });
                    emit_error_event(
                        err.disposition(),
                        err.recovery_action(),
                        err.category(),
                        failure.fault.name(),
                    );
                    return Err(err.into_submission_error());
                }
                return Err(make_ambiguous_wire_err(
                    op,
                    failure.fault,
                    failure.http_status,
                    failure.response_bytes,
                ));
            }
        };

        if let Ok(mut guard) = self.ledger.lock() {
            guard.commit_nonce_floor(&reservation_token);
        }

        let tx_id = wire_response
            .tx_or_operation_id()
            .copied()
            .unwrap_or([0xA5_u8; BYTES64_IDENTIFIER_BYTES]);
        let tier = wire_response
            .settlement_tier()
            .unwrap_or(plan_params.minimum_confirmation_tier());
        let units_consumed = wire_response
            .sponsorship_units_consumed()
            .unwrap_or(requested_units)
            .min(plan_params.max_sponsor_units());

        let receipt = build_submission_receipt(
            &plan_params,
            dedup_key,
            SubmissionSettlementStatus::ProvisionalReserved,
            tier,
            tx_id,
            now_unix_millis,
            units_consumed,
        )?;

        settle_receipt_in_store(
            self,
            op,
            payload_stage_key,
            now_unix_millis,
            active_fence,
            composite_fp,
            &receipt,
        )
        .await?;

        emit_outcome_event("receipt");
        Ok(SubmissionOutput::Receipt(receipt))
    }
}
