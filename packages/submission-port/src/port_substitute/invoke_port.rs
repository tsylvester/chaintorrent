//! Stateful [`ISubmissionPort`] implementation, provisional lifecycle hooks, and `QueryReceipt` execution for [`super::SubmissionPortSubstitute`] running under single-mutex critical sections dropped strictly ahead of returning ready futures (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-03`, `XA-11`, `X33`).

use std::sync::PoisonError;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};

use crate::declaration::{
    MAX_SPONSOR_UNITS, SubmissionDeduplicationKey, SubmissionFinalityMode, SubmissionOperationKind,
    SubmissionReceipt, SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor,
    SubmissionReceiptView, SubmissionSettlementStatus,
};
use crate::error::{
    AmbiguousInFlightRecoveryAction, PreEffectSubmissionDisposition,
    PreEffectSubmissionRefusalDetail, SettledPostEffectRecoveryAction, SubmissionError,
    SubmissionMemberErrorOutcome, TypedSubmissionMemberErrorParams, ValueRefusalRecoveryAction,
};
use crate::port::{
    ISubmissionPort, SubmissionAbsentStatus, SubmissionObservedRefusal, SubmissionOutput,
    SubmissionPendingStatus, SubmissionPortFuture, SubmissionPortParams, SubmissionPortPayload,
    SubmissionPortReturn,
};

use super::interface::{
    SubmissionPortSubstitute, SubmissionSubstituteMemberError, SubmissionSubstituteState,
};
use super::interface_substitute::{StoredSubmissionEntry, StoredSubmissionRecord, SubstituteState};
use super::invoke_submit::{
    build_replayed_failure_error, derive_deterministic_tx_id, encode_receipt_from_record,
};
use super::invoke_telemetry::{build_invoke_span, finalize_outcome, ready_err};
use super::invoke_validate::make_pre_effect_refusal;

impl SubmissionPortSubstitute {
    fn execute_provisional_hook(
        &self,
        guard: &mut SubstituteState,
        params: &SubmissionPortParams,
        fencing_token: Option<FencingToken>,
        deduplication_key: SubmissionDeduplicationKey,
    ) -> SubmissionPortReturn {
        let identifier = self.declaration.identifier();
        let funding_mode = self.declaration.funding_mode();
        let operation_kind = params.plan_params.operation_kind();
        let min_tier = params.plan_params.minimum_confirmation_tier();
        let now_millis = guard.current_unix_millis.get();
        let record_version = self
            .declaration
            .emitted_outcome_record_versions()
            .first()
            .copied()
            .unwrap_or(SettlementOutcomeRecordVersion::V1);
        let token = fencing_token.unwrap_or_else(FencingToken::initial);

        match guard.active_state {
            SubmissionSubstituteState::SettledPostEffectRevert => {
                let fact_bytes = deduplication_key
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
                        deduplication_key,
                        StoredSubmissionEntry::ObservedRefusal(Box::new(observation)),
                    );
                }
                return Err(SubmissionError::from_typed_member_source(
                    TypedSubmissionMemberErrorParams {
                        identifier,
                        member_source: Box::new(
                            SubmissionSubstituteMemberError::OnChainExecutionReverted {
                                operation_kind,
                            },
                        ),
                        outcome: SubmissionMemberErrorOutcome::SettledPostEffectFailure {
                            recovery_action:
                                SettledPostEffectRecoveryAction::InspectObservedSettlement,
                        },
                    },
                ));
            }
            SubmissionSubstituteState::AmbiguousBroadcastInFlight => {
                let tx_id = derive_deterministic_tx_id(&deduplication_key);
                guard
                    .submissions
                    .entry(deduplication_key)
                    .or_insert_with(|| {
                        StoredSubmissionEntry::Positive(Box::new(StoredSubmissionRecord {
                            form_descriptor:
                                SubmissionReceiptFormDescriptor::ProvisionalReservation,
                            finality_mode: SubmissionFinalityMode::Compensable,
                            settlement_status: SubmissionSettlementStatus::ProvisionalReserved,
                            settlement_tier: min_tier,
                            observed_tier: None,
                            tx_or_operation_id: tx_id,
                            submitted_at_unix_millis: now_millis,
                            settled_at_unix_millis: now_millis,
                            sponsorship_units_consumed: 0,
                        }))
                    });
                return Err(SubmissionError::from_typed_member_source(
                    TypedSubmissionMemberErrorParams {
                        identifier,
                        member_source: Box::new(
                            SubmissionSubstituteMemberError::BroadcastOutcomeAmbiguous {
                                operation_kind,
                            },
                        ),
                        outcome: SubmissionMemberErrorOutcome::AmbiguousInFlightFailure {
                            recovery_action:
                                AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
                        },
                    },
                ));
            }
            SubmissionSubstituteState::Healthy
            | SubmissionSubstituteState::SponsorPoolDepleted
            | SubmissionSubstituteState::PreEffectUnavailable
            | SubmissionSubstituteState::PreEffectPolicyRejected
            | SubmissionSubstituteState::DeadlineElapsedBeforeEffect => {}
        }

        let target_status = match operation_kind {
            SubmissionOperationKind::CompensateProvisional => {
                SubmissionSettlementStatus::Compensated
            }
            SubmissionOperationKind::FinalizeProvisional => SubmissionSettlementStatus::Finalized,
            SubmissionOperationKind::SubmitIntent | SubmissionOperationKind::QueryReceipt => {
                SubmissionSettlementStatus::Finalized
            }
        };

        if let Some(existing) = guard.submissions.get_mut(&deduplication_key) {
            match existing {
                StoredSubmissionEntry::ObservedRefusal(obs) => {
                    return Err(build_replayed_failure_error(
                        identifier,
                        record_version,
                        token,
                        obs,
                    ));
                }
                StoredSubmissionEntry::Positive(record) => {
                    if record.settlement_status == target_status {
                        let receipt = encode_receipt_from_record(
                            identifier,
                            funding_mode,
                            deduplication_key,
                            record,
                        )?;
                        return Ok(SubmissionOutput::Receipt(receipt));
                    }
                    let conflict = matches!(
                        (record.settlement_status, operation_kind),
                        (
                            SubmissionSettlementStatus::Finalized,
                            SubmissionOperationKind::CompensateProvisional
                        ) | (
                            SubmissionSettlementStatus::Compensated,
                            SubmissionOperationKind::FinalizeProvisional
                        )
                    );
                    if conflict {
                        return Err(SubmissionError::from_typed_member_source(
                            TypedSubmissionMemberErrorParams {
                                identifier,
                                member_source: Box::new(
                                    SubmissionSubstituteMemberError::ProvisionalTransitionConflict {
                                        existing_status: record.settlement_status,
                                        requested_operation: operation_kind,
                                    },
                                ),
                                outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                                    recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                                    unconsumed_signed_intent: None,
                                },
                            },
                        ));
                    }
                    let refund_units =
                        if operation_kind == SubmissionOperationKind::CompensateProvisional {
                            record.sponsorship_units_consumed
                        } else {
                            0
                        };
                    record.form_descriptor =
                        SubmissionReceiptFormDescriptor::ProvisionalReservation;
                    record.finality_mode = SubmissionFinalityMode::Compensable;
                    record.settlement_status = target_status;
                    record.settlement_tier = min_tier;
                    record.observed_tier = Some(min_tier);
                    record.settled_at_unix_millis = now_millis;
                    if refund_units > 0 {
                        record.sponsorship_units_consumed = 0;
                    }
                    let receipt = encode_receipt_from_record(
                        identifier,
                        funding_mode,
                        deduplication_key,
                        record,
                    )?;
                    if refund_units > 0 {
                        guard.remaining_sponsor_budget_units = guard
                            .remaining_sponsor_budget_units
                            .saturating_add(refund_units)
                            .min(MAX_SPONSOR_UNITS);
                    }
                    return Ok(SubmissionOutput::Receipt(receipt));
                }
            }
        }

        let tx_or_operation_id = derive_deterministic_tx_id(&deduplication_key);
        let record = StoredSubmissionRecord {
            form_descriptor: SubmissionReceiptFormDescriptor::ProvisionalReservation,
            finality_mode: SubmissionFinalityMode::Compensable,
            settlement_status: target_status,
            settlement_tier: min_tier,
            observed_tier: Some(min_tier),
            tx_or_operation_id,
            submitted_at_unix_millis: now_millis,
            settled_at_unix_millis: now_millis,
            sponsorship_units_consumed: 0,
        };
        let receipt = encode_receipt_from_record(
            identifier,
            funding_mode,
            deduplication_key.clone(),
            &record,
        )?;
        guard.submissions.insert(
            deduplication_key,
            StoredSubmissionEntry::Positive(Box::new(record)),
        );
        Ok(SubmissionOutput::Receipt(receipt))
    }

    fn execute_query_receipt(
        &self,
        guard: &SubstituteState,
        params: &SubmissionPortParams,
        deduplication_key: SubmissionDeduplicationKey,
    ) -> SubmissionPortReturn {
        let identifier = self.declaration.identifier();
        let funding_mode = self.declaration.funding_mode();
        let now_nonzero = guard.current_unix_millis;
        let min_tier = params.plan_params.minimum_confirmation_tier();

        let Some(entry) = guard.submissions.get(&deduplication_key) else {
            return Ok(SubmissionOutput::Absent(SubmissionAbsentStatus {
                identifier,
                deduplication_key,
                observed_at_unix_millis: now_nonzero,
            }));
        };
        match entry {
            StoredSubmissionEntry::ObservedRefusal(obs) => Ok(SubmissionOutput::ObservedRefusal(
                SubmissionObservedRefusal {
                    identifier,
                    deduplication_key,
                    observation: (**obs).clone(),
                },
            )),
            StoredSubmissionEntry::Positive(record) => {
                let Some(observed_tier) = record.observed_tier else {
                    return Ok(SubmissionOutput::Pending(SubmissionPendingStatus {
                        identifier,
                        deduplication_key,
                        observed_tier: None,
                        observed_at_unix_millis: now_nonzero,
                    }));
                };
                if !observed_tier.satisfies_minimum(min_tier) {
                    return Ok(SubmissionOutput::Pending(SubmissionPendingStatus {
                        identifier,
                        deduplication_key,
                        observed_tier: Some(observed_tier),
                        observed_at_unix_millis: now_nonzero,
                    }));
                }
                let receipt = match record.form_descriptor {
                    SubmissionReceiptFormDescriptor::ProvisionalReservation => {
                        encode_receipt_from_record(
                            identifier,
                            funding_mode,
                            deduplication_key,
                            record,
                        )?
                    }
                    SubmissionReceiptFormDescriptor::OnChainCommit
                    | SubmissionReceiptFormDescriptor::ConfirmedSettlement => {
                        SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
                            form_descriptor: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
                            view: SubmissionReceiptView {
                                identifier,
                                funding_mode,
                                finality_mode: SubmissionFinalityMode::Resumable,
                                settlement_status: SubmissionSettlementStatus::ConfirmedAtTier,
                                settlement_tier: observed_tier,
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
                                PreEffectSubmissionRefusalDetail::DeclarationValidation(Box::new(
                                    err,
                                )),
                                None,
                            )
                        })?
                    }
                };
                Ok(SubmissionOutput::Receipt(receipt))
            }
        }
    }
}

impl ISubmissionPort for SubmissionPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        let outcome = {
            let mut guard = self
                .shared_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let active_state = guard.active_state;
            let span = build_invoke_span(
                &self.declaration,
                &params.plan_params,
                &payload,
                active_state,
            );
            let _entered = span.enter();
            let fencing_token = payload.fencing_token;

            match self.check_outer_pre_effect_state(active_state, &params, payload) {
                Err(err) => ready_err(err),
                Ok(admitted_payload) => {
                    match self.validate_receipt_tls_and_composition(&params, admitted_payload) {
                        Err(err) => ready_err(err),
                        Ok(validated) => {
                            let result = match params.plan_params.operation_kind() {
                                SubmissionOperationKind::SubmitIntent => self
                                    .execute_submit_intent(
                                        &mut guard,
                                        &params,
                                        fencing_token,
                                        validated,
                                    ),
                                SubmissionOperationKind::CompensateProvisional
                                | SubmissionOperationKind::FinalizeProvisional => self
                                    .execute_provisional_hook(
                                        &mut guard,
                                        &params,
                                        fencing_token,
                                        validated.deduplication_key,
                                    ),
                                SubmissionOperationKind::QueryReceipt => self
                                    .execute_query_receipt(
                                        &guard,
                                        &params,
                                        validated.deduplication_key,
                                    ),
                            };
                            finalize_outcome(result)
                        }
                    }
                }
            }
        };
        Box::pin(std::future::ready(outcome))
    }
}
