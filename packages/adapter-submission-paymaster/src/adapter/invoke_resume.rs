//! `ResumeByKey` execution pipeline (`QueryReceipt`, `CompensateProvisional`, `FinalizeProvisional`, and `SubmitIntent` custody resume) for [`super::PaymasterSubmissionAdapter`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use idempotency_store_port::port::{IdempotencyStoreOutput, StageResumeDecision};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::TlsProfileDescriptorReceiptParams;
use submission_port::acceptance::{SubmissionInputFormDescriptors, admit_submission_composition};
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParameters, SubmissionReceiptFormDescriptor,
    SubmissionSettlementStatus, signed_intent_single_use_form_descriptor,
};
use submission_port::error::{
    PreEffectRecoveryAction, SubmissionError, ValueRefusalRecoveryAction,
};
use submission_port::port::{
    SubmissionAbsentStatus, SubmissionKeyedRequest, SubmissionObservedRefusal, SubmissionOutput,
    SubmissionPendingStatus,
};

use crate::error::{
    PaymasterErrorOutcome, PaymasterSponsorshipPolicyFault, PaymasterSubmissionError,
    PaymasterSubmissionErrorKind, TypedPaymasterSubmissionErrorParams,
};

use super::chain_calls::query_chain_settlement_reference;
use super::custody::{
    DecodedReplayOutcome, decode_replayed_outcome, make_replayed_failure_error,
    resume_custody_by_key, settle_receipt_in_store,
};
use super::inner_calls::read_wall_clock_millis;
use super::interface::{PaymasterSubmissionAdapter, PaymasterWireResponseKind};
use super::invoke_helpers::{build_submission_receipt, nonzero_observed_millis};
use super::telemetry::{
    emit_error_event, emit_outcome_event, make_ambiguous_wire_err, make_pre_effect_err,
    make_value_refusal_err,
};
use super::wire_decode::encode_paymaster_wire_request;

impl PaymasterSubmissionAdapter {
    pub(super) async fn handle_resume_by_key(
        &self,
        plan_params: SubmissionPlanParameters,
        payload_stage_key: StageIdempotencyKey,
        provided_fingerprint: Option<InputFingerprint>,
        keyed: SubmissionKeyedRequest,
    ) -> Result<SubmissionOutput, SubmissionError> {
        let op = plan_params.operation_kind();
        let chain_ns = plan_params.target_chain_id().namespace();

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
                None,
                "nonzero_paid_intent",
            ));
        }

        if !self
            .settings
            .admitted_chain_ids()
            .contains(plan_params.target_chain_id())
            || keyed.deduplication_key.chain_id() != plan_params.target_chain_id()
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
                None,
                "chain_id_not_admitted",
            ));
        }

        if self
            .declaration
            .admits_tls_profile(&keyed.tls_profile)
            .is_err()
            || keyed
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
                None,
                "tls_profile_rejected",
            ));
        }

        let (single_use_form, sponsorship_form, quota_form) = match op {
            SubmissionOperationKind::SubmitIntent => (
                Some(signed_intent_single_use_form_descriptor(
                    plan_params.signed_intent_form(),
                )),
                plan_params.sponsorship_envelope_form(),
                plan_params.quota_allowance_form(),
            ),
            SubmissionOperationKind::QueryReceipt
            | SubmissionOperationKind::CompensateProvisional
            | SubmissionOperationKind::FinalizeProvisional => (None, None, None),
        };
        let input_forms = SubmissionInputFormDescriptors {
            signed_intent_form: plan_params.signed_intent_form(),
            signed_intent_single_use_form: single_use_form,
            intent_action: keyed.deduplication_key.action_kind(),
            replay_keying_mode: keyed.deduplication_key.intent_nonce().replay_mode(),
            tls_profile_form: keyed.tls_profile.form_descriptor(),
            tls_zero_rtt_disabled: true,
            sponsorship_envelope_form: sponsorship_form,
            quota_allowance_form: quota_form,
        };
        if keyed.deduplication_key.action_kind() == IntentActionKind::Lock {
            return Err(make_value_refusal_err(
                op,
                PaymasterSubmissionErrorKind::SponsorshipPolicy {
                    fault: PaymasterSponsorshipPolicyFault::UnsponsorableLockAction,
                    funding_mode: SubmissionFundingMode::Sponsored,
                    payment_class: Some(plan_params.payment_class()),
                    action_kind: Some(IntentActionKind::Lock),
                    chain_namespace: Some(chain_ns),
                },
                ValueRefusalRecoveryAction::FundSelfFundedRoute,
                None,
                "unsponsorable_lock_action",
            ));
        }
        if admit_submission_composition(&self.declaration, &plan_params, input_forms).is_err() {
            return Err(make_value_refusal_err(
                op,
                PaymasterSubmissionErrorKind::SponsorshipPolicy {
                    fault: PaymasterSponsorshipPolicyFault::SponsorBudgetExceeded,
                    funding_mode: SubmissionFundingMode::Sponsored,
                    payment_class: Some(plan_params.payment_class()),
                    action_kind: Some(keyed.deduplication_key.action_kind()),
                    chain_namespace: Some(chain_ns),
                },
                ValueRefusalRecoveryAction::CorrectInputAndRetry,
                None,
                "composition_admission_refused",
            ));
        }

        let (now_unix_millis, _) = read_wall_clock_millis(self, op, payload_stage_key, None)?;

        let active_fence: Option<(FencingToken, InputFingerprint)> = match op {
            SubmissionOperationKind::QueryReceipt => {
                let _ = query_chain_settlement_reference(
                    self,
                    op,
                    payload_stage_key,
                    &plan_params,
                    now_unix_millis,
                    None,
                )
                .await?;
                None
            }
            SubmissionOperationKind::SubmitIntent
            | SubmissionOperationKind::CompensateProvisional
            | SubmissionOperationKind::FinalizeProvisional => {
                let resumed = resume_custody_by_key(
                    self,
                    op,
                    payload_stage_key,
                    now_unix_millis,
                    plan_params.signed_intent_form(),
                    provided_fingerprint,
                )
                .await?;
                match resumed {
                    Some(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => match resp.decision
                    {
                        StageResumeDecision::ReclaimedInFlight(reclaimed) => Some((
                            reclaimed.active_fencing_token,
                            reclaimed.recorded_fingerprint.composite_fingerprint(),
                        )),
                        StageResumeDecision::SettledReplay(replay) => {
                            let expected_form = match plan_params.finality_mode() {
                                SubmissionFinalityMode::Compensable => {
                                    SubmissionReceiptFormDescriptor::ProvisionalReservation
                                }
                                SubmissionFinalityMode::Resumable => {
                                    SubmissionReceiptFormDescriptor::ConfirmedSettlement
                                }
                                SubmissionFinalityMode::Terminal => {
                                    SubmissionReceiptFormDescriptor::OnChainCommit
                                }
                            };
                            match decode_replayed_outcome(
                                &replay.outcome_record,
                                keyed.deduplication_key.clone(),
                                expected_form,
                            ) {
                                Some(DecodedReplayOutcome::ReplayedFailure(observed)) => {
                                    return Err(make_replayed_failure_error(observed));
                                }
                                Some(DecodedReplayOutcome::Receipt(receipt))
                                    if op == SubmissionOperationKind::SubmitIntent =>
                                {
                                    emit_outcome_event("receipt");
                                    return Ok(SubmissionOutput::Receipt(receipt));
                                }
                                Some(DecodedReplayOutcome::Receipt(_)) | None => None,
                            }
                        }
                    },
                    Some(_) => {
                        return Err(make_pre_effect_err(op, None, "unexpected_store_output"));
                    }
                    None => None,
                }
            }
        };

        let Some(request_body) = encode_paymaster_wire_request(
            op,
            &keyed.deduplication_key,
            plan_params.max_sponsor_units(),
        ) else {
            return Err(make_pre_effect_err(op, None, "wire_request_encode_failed"));
        };

        let wire_response = match self
            .execute_with_retries(payload_stage_key, op, chain_ns, &request_body)
            .await
        {
            Ok(resp) => resp,
            Err(failure) => {
                if failure.after_broadcast {
                    return Err(make_ambiguous_wire_err(
                        op,
                        failure.fault,
                        failure.http_status,
                        failure.response_bytes,
                    ));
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
        };

        match wire_response.kind() {
            PaymasterWireResponseKind::ReceiptPending => {
                emit_outcome_event("pending");
                Ok(SubmissionOutput::Pending(SubmissionPendingStatus {
                    identifier: SubmissionIdentifier::Paymaster,
                    deduplication_key: keyed.deduplication_key,
                    observed_tier: wire_response.settlement_tier(),
                    observed_at_unix_millis: nonzero_observed_millis(now_unix_millis),
                }))
            }
            PaymasterWireResponseKind::ReceiptAbsent => {
                emit_outcome_event("absent");
                Ok(SubmissionOutput::Absent(SubmissionAbsentStatus {
                    identifier: SubmissionIdentifier::Paymaster,
                    deduplication_key: keyed.deduplication_key,
                    observed_at_unix_millis: nonzero_observed_millis(now_unix_millis),
                }))
            }
            PaymasterWireResponseKind::ObservedRefusal => {
                let Some(observation) = wire_response.observed_settlement().cloned() else {
                    return Err(make_pre_effect_err(op, None, "missing_observed_settlement"));
                };
                emit_outcome_event("observed_refusal");
                Ok(SubmissionOutput::ObservedRefusal(
                    SubmissionObservedRefusal {
                        identifier: SubmissionIdentifier::Paymaster,
                        deduplication_key: keyed.deduplication_key,
                        observation,
                    },
                ))
            }
            PaymasterWireResponseKind::SubmitAccepted
            | PaymasterWireResponseKind::ReceiptConfirmed
            | PaymasterWireResponseKind::ProvisionalCompensated
            | PaymasterWireResponseKind::ProvisionalFinalized => {
                let settlement_status = match wire_response.kind() {
                    PaymasterWireResponseKind::ProvisionalCompensated => {
                        if let Ok(mut guard) = self.ledger.lock() {
                            guard.release_provisional_by_key(&keyed.deduplication_key);
                        }
                        SubmissionSettlementStatus::Compensated
                    }
                    PaymasterWireResponseKind::ProvisionalFinalized => {
                        if let Ok(mut guard) = self.ledger.lock() {
                            guard.finalize_provisional_by_key(&keyed.deduplication_key);
                        }
                        SubmissionSettlementStatus::Finalized
                    }
                    PaymasterWireResponseKind::ReceiptConfirmed => {
                        match plan_params.finality_mode() {
                            SubmissionFinalityMode::Compensable => {
                                SubmissionSettlementStatus::ProvisionalReserved
                            }
                            SubmissionFinalityMode::Resumable => {
                                SubmissionSettlementStatus::ConfirmedAtTier
                            }
                            SubmissionFinalityMode::Terminal => {
                                SubmissionSettlementStatus::BroadcastCommitted
                            }
                        }
                    }
                    PaymasterWireResponseKind::SubmitAccepted
                    | PaymasterWireResponseKind::ReceiptPending
                    | PaymasterWireResponseKind::ReceiptAbsent
                    | PaymasterWireResponseKind::ObservedRefusal => {
                        SubmissionSettlementStatus::ProvisionalReserved
                    }
                };
                let tx_id = wire_response
                    .tx_or_operation_id()
                    .copied()
                    .unwrap_or([0xA5_u8; BYTES64_IDENTIFIER_BYTES]);
                let tier = wire_response
                    .settlement_tier()
                    .unwrap_or(plan_params.minimum_confirmation_tier());
                let units = wire_response
                    .sponsorship_units_consumed()
                    .unwrap_or(plan_params.max_sponsor_units().min(1))
                    .min(plan_params.max_sponsor_units());

                let receipt = build_submission_receipt(
                    &plan_params,
                    keyed.deduplication_key,
                    settlement_status,
                    tier,
                    tx_id,
                    now_unix_millis,
                    units,
                )?;
                if let Some((fence, fp)) = active_fence {
                    settle_receipt_in_store(
                        self,
                        op,
                        payload_stage_key,
                        now_unix_millis,
                        fence,
                        fp,
                        &receipt,
                    )
                    .await?;
                }
                emit_outcome_event("receipt");
                Ok(SubmissionOutput::Receipt(receipt))
            }
        }
    }
}
