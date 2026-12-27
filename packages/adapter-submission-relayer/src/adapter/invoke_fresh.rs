//! `Fresh` `SubmitIntent` execution pipeline for [`super::RelayerSubmissionAdapter`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentReceiptParams};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};
use submission_port::acceptance::{SubmissionInputFormDescriptors, admit_submission_composition};
use submission_port::declaration::{
    QuotaActionCheckParams, QuotaAllowanceReceiptParams, QuotaDebitParams,
    SponsorshipEnvelopeReceiptParams, SubmissionDeduplicationKey, SubmissionOperationKind,
    SubmissionPlanParameters, SubmissionReceiptReceiptParams,
    signed_intent_single_use_form_descriptor,
};
use submission_port::error::{
    AmbiguousInFlightRecoveryAction, PreEffectRecoveryAction, SettledPostEffectRecoveryAction,
    UnsponsorableIntentAction, ValueRefusalRecoveryAction,
};
use submission_port::port::{SubmissionFreshInput, SubmissionOutput, SubmissionPortReturn};

use crate::error::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams, RelayerTransportStage, RelayerWireResponseRejection,
};
use crate::settings::RelayerSettingsField;

use super::accounting::{
    AccountingReservationRefusal, CommitProvisionalParams, ReserveProvisionalParams,
    check_and_reserve_provisional, commit_provisional_accounting,
};
use super::interface::{
    RelayerSubmissionAdapter, RelayerWireDecodeDeps, RelayerWireDecodeParams,
    RelayerWireDecodePayload, RelayerWireResponse,
};
use super::invoke_helpers::{
    frame_intent_canonically, sponsorship_refusal, verify_sponsorship_envelope_signature,
};
use super::invoke_ports::{
    acquire_durable_stage_lease, extract_intent_metadata, quota_view_matches_intent,
    read_wall_clock_with_intent, release_pre_effect_custody, tls_profile_matches_pin,
};
use super::telemetry::{emit_bound_or_deadline_warning, emit_success_outcome};
use super::transport::{
    TransportExchangeError, TransportExchangeRequest, execute_transport_exchange,
};
use super::wire_decode::decode_relayer_wire_response;

impl RelayerSubmissionAdapter {
    pub(super) async fn invoke_fresh(
        &self,
        plan: &SubmissionPlanParameters,
        exec_key: ExecutionStageIdempotencyKey,
        fresh: SubmissionFreshInput,
        effective_deadline_millis: u64,
    ) -> SubmissionPortReturn {
        let operation = plan.operation_kind();
        let stage_key = exec_key.into_stage_idempotency_key();

        if operation != SubmissionOperationKind::SubmitIntent {
            return Err(Self::finish_error(sponsorship_refusal(
                plan,
                stage_key,
                plan.sponsorship_envelope_form(),
                plan.quota_allowance_form(),
                fresh.signed_intent,
            )));
        }

        if self
            .declaration
            .admits_tls_profile(&fresh.tls_profile)
            .is_err()
            || !tls_profile_matches_pin(
                &fresh.tls_profile,
                self.settings.tls_profile(),
                self.enforces_settings_tls_pin(),
            )
        {
            return Err(Self::finish_error(RelayerSubmissionError::new(
                RelayerSubmissionErrorParams {
                    operation,
                    stage_idempotency_key: Some(stage_key),
                    cause: RelayerSubmissionCause::TlsChannelRejected {
                        stage: RelayerTransportStage::PinnedMlDsa87Verify,
                        profile_form: fresh.tls_profile.form_descriptor(),
                    },
                    outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                        unconsumed_signed_intent: Some(fresh.signed_intent),
                    },
                },
            )));
        }

        let intent_view = match fresh
            .signed_intent
            .decode_receipt(SignedIntentReceiptParams {
                accepted_form: plan.signed_intent_form(),
            }) {
            Ok(v) => v,
            Err(_) => {
                return Err(Self::finish_error(sponsorship_refusal(
                    plan,
                    stage_key,
                    plan.sponsorship_envelope_form(),
                    plan.quota_allowance_form(),
                    fresh.signed_intent,
                )));
            }
        };

        let (expires_at_unix_seconds, intent_action, call_payload_len) =
            extract_intent_metadata(&intent_view);

        if intent_action == IntentActionKind::Lock {
            return Err(Self::finish_error(RelayerSubmissionError::new(
                RelayerSubmissionErrorParams {
                    operation,
                    stage_idempotency_key: Some(stage_key),
                    cause: RelayerSubmissionCause::UnsponsorableActionRefused {
                        action_kind: UnsponsorableIntentAction::Lock,
                    },
                    outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
                        unconsumed_signed_intent: Some(fresh.signed_intent),
                    },
                },
            )));
        }

        let input_forms = SubmissionInputFormDescriptors {
            signed_intent_form: fresh.signed_intent.form_descriptor(),
            signed_intent_single_use_form: Some(signed_intent_single_use_form_descriptor(
                fresh.signed_intent.form_descriptor(),
            )),
            intent_action,
            replay_keying_mode: plan.replay_keying_mode(),
            tls_profile_form: fresh.tls_profile.form_descriptor(),
            tls_zero_rtt_disabled: true,
            sponsorship_envelope_form: fresh
                .sponsorship_envelope
                .as_ref()
                .map(|e| e.form_descriptor()),
            quota_allowance_form: fresh.quota_allowance.as_ref().map(|q| q.form_descriptor()),
        };
        if admit_submission_composition(&self.declaration, plan, input_forms).is_err() {
            return Err(Self::finish_error(sponsorship_refusal(
                plan,
                stage_key,
                input_forms.sponsorship_envelope_form,
                input_forms.quota_allowance_form,
                fresh.signed_intent,
            )));
        }

        let effective_max_call_payload_bytes = plan
            .max_call_payload_bytes()
            .min(self.settings.max_call_payload_bytes());
        if call_payload_len > effective_max_call_payload_bytes {
            emit_bound_or_deadline_warning(
                operation,
                RelayerSettingsField::MaxCallPayloadBytes,
                "call_payload_exceeds_bound",
            );
            return Err(Self::finish_error(sponsorship_refusal(
                plan,
                stage_key,
                plan.sponsorship_envelope_form(),
                plan.quota_allowance_form(),
                fresh.signed_intent,
            )));
        }

        let dedup_key = match SubmissionDeduplicationKey::from_signed_intent_view(&intent_view) {
            Ok(k) => k,
            Err(_) => {
                return Err(Self::finish_error(sponsorship_refusal(
                    plan,
                    stage_key,
                    plan.sponsorship_envelope_form(),
                    plan.quota_allowance_form(),
                    fresh.signed_intent,
                )));
            }
        };

        let mut signed_intent = fresh.signed_intent;
        let mut requested_units = plan.max_sponsor_units();
        let mut sponsorship_valid_until = expires_at_unix_seconds;
        if let Some(sponsorship) = fresh.sponsorship_envelope {
            let expected_form = plan
                .sponsorship_envelope_form()
                .unwrap_or_else(|| sponsorship.form_descriptor());
            let sp_view = match sponsorship.decode_receipt(SponsorshipEnvelopeReceiptParams {
                accepted_form: expected_form,
            }) {
                Ok(v) => v,
                Err(_) => {
                    return Err(Self::finish_error(sponsorship_refusal(
                        plan,
                        stage_key,
                        Some(expected_form),
                        plan.quota_allowance_form(),
                        signed_intent,
                    )));
                }
            };
            if &sp_view.chain_id != dedup_key.chain_id()
                || &sp_view.beneficiary_principal != dedup_key.acting_identity()
                || sp_view.intent_nonce != dedup_key.intent_nonce()
                || &sp_view.unsigned_intent_digest != dedup_key.unsigned_intent_commitment()
            {
                return Err(Self::finish_error(sponsorship_refusal(
                    plan,
                    stage_key,
                    Some(expected_form),
                    plan.quota_allowance_form(),
                    signed_intent,
                )));
            }
            requested_units = requested_units.min(sp_view.max_sponsor_units);
            sponsorship_valid_until = sp_view.valid_until_unix_seconds;
            signed_intent = match verify_sponsorship_envelope_signature(
                &self.inner_deps.signature_deps,
                &self.transport,
                exec_key,
                expected_form,
                &sp_view,
                operation,
                signed_intent,
            )
            .await
            {
                Ok(si) => si,
                Err(err) => return Err(Self::finish_error(err)),
            };
        }

        let quota_checked = if let Some(quota) = fresh.quota_allowance {
            let expected_q_form = plan
                .quota_allowance_form()
                .unwrap_or_else(|| quota.form_descriptor());
            let q_view = match quota.decode_receipt(QuotaAllowanceReceiptParams {
                accepted_form: expected_q_form,
            }) {
                Ok(v) => v,
                Err(_) => {
                    return Err(Self::finish_error(sponsorship_refusal(
                        plan,
                        stage_key,
                        plan.sponsorship_envelope_form(),
                        Some(expected_q_form),
                        signed_intent,
                    )));
                }
            };
            let admits = quota
                .admits_action(QuotaActionCheckParams {
                    action_kind: intent_action,
                })
                .unwrap_or(false);
            if !admits {
                return Err(Self::finish_error(sponsorship_refusal(
                    plan,
                    stage_key,
                    plan.sponsorship_envelope_form(),
                    Some(expected_q_form),
                    signed_intent,
                )));
            }
            Some((quota, q_view))
        } else {
            None
        };

        let (framed_bytes, signed_intent) = match frame_intent_canonically(
            &self.inner_deps.chain_forms_deps,
            stage_key,
            &intent_view,
            plan,
            signed_intent,
        ) {
            Ok(pair) => pair,
            Err(err) => return Err(Self::finish_error(err)),
        };

        let (now_unix_millis, signed_intent) = match read_wall_clock_with_intent(
            &self.inner_deps.clock_deps,
            self.inner_deps.clock_identifier,
            stage_key,
            operation,
            signed_intent,
        ) {
            Ok(pair) => pair,
            Err(err) => return Err(Self::finish_error(err)),
        };
        let now_unix_seconds = now_unix_millis.checked_div(1_000).unwrap_or(0);

        if now_unix_seconds >= expires_at_unix_seconds
            || now_unix_seconds >= sponsorship_valid_until
        {
            return Err(Self::finish_error(sponsorship_refusal(
                plan,
                stage_key,
                plan.sponsorship_envelope_form(),
                plan.quota_allowance_form(),
                signed_intent,
            )));
        }

        if let Some((quota, q_view)) = quota_checked
            && (!quota_view_matches_intent(&q_view, &dedup_key, now_unix_seconds)
                || quota
                    .checked_debit(QuotaDebitParams {
                        action_kind: intent_action,
                        units: requested_units.max(1),
                        now_unix_seconds,
                    })
                    .is_err())
        {
            return Err(Self::finish_error(RelayerSubmissionError::new(
                RelayerSubmissionErrorParams {
                    operation,
                    stage_idempotency_key: Some(stage_key),
                    cause: RelayerSubmissionCause::LiabilityCeilingBreached {
                        requested_sponsor_units: requested_units,
                        ceiling_sponsor_units: self
                            .settings
                            .liability_ceilings()
                            .max_per_intent_sponsor_units(),
                        quota_form: Some(quota.form_descriptor()),
                    },
                    outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                        recovery_action: PreEffectRecoveryAction::QueueUntilSponsorshipReturns,
                        unconsumed_signed_intent: Some(signed_intent),
                    },
                },
            )));
        }

        let mut accounting_guard = match check_and_reserve_provisional(
            &self.accounting,
            &ReserveProvisionalParams {
                chain_id: dedup_key.chain_id().clone(),
                acting_identity: dedup_key.acting_identity().clone(),
                intent_nonce: dedup_key.intent_nonce(),
                deduplication_key: dedup_key.clone(),
                requested_units,
                now_unix_seconds,
                ceilings: self.settings.liability_ceilings(),
            },
        ) {
            Ok(guard) => guard,
            Err(AccountingReservationRefusal::NonceReplay { intent_nonce }) => {
                return Err(Self::finish_error(RelayerSubmissionError::new(
                    RelayerSubmissionErrorParams {
                        operation,
                        stage_idempotency_key: Some(stage_key),
                        cause: RelayerSubmissionCause::NonceReplayRejected {
                            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                            chain_namespace: dedup_key.chain_id().namespace(),
                            intent_nonce: Some(intent_nonce),
                        },
                        outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                            recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                            unconsumed_signed_intent: Some(signed_intent),
                        },
                    },
                )));
            }
            Err(AccountingReservationRefusal::LiabilityCeiling {
                governing_field,
                requested_units: req_u,
                ceiling_units,
            }) => {
                emit_bound_or_deadline_warning(
                    operation,
                    governing_field,
                    "liability_ceiling_breached",
                );
                return Err(Self::finish_error(RelayerSubmissionError::new(
                    RelayerSubmissionErrorParams {
                        operation,
                        stage_idempotency_key: Some(stage_key),
                        cause: RelayerSubmissionCause::LiabilityCeilingBreached {
                            requested_sponsor_units: req_u,
                            ceiling_sponsor_units: ceiling_units,
                            quota_form: plan.quota_allowance_form(),
                        },
                        outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                            recovery_action: PreEffectRecoveryAction::QueueUntilSponsorshipReturns,
                            unconsumed_signed_intent: Some(signed_intent),
                        },
                    },
                )));
            }
        };

        let lease = match acquire_durable_stage_lease(
            &self.inner_deps.idempotency_store_deps,
            &self.inner_deps.idempotency_store_call_params,
            exec_key,
            &dedup_key,
            now_unix_millis,
            operation,
            signed_intent,
        )
        .await
        {
            Ok(l) => l,
            Err(err) => return Err(Self::finish_error(err)),
        };

        let exchange_res = execute_transport_exchange(
            &self.transport,
            &self.settings,
            &self.inner_deps.signature_deps,
            TransportExchangeRequest {
                operation,
                #[cfg(any(test, feature = "test-support"))]
                finality_mode: plan.finality_mode(),
                #[cfg(any(test, feature = "test-support"))]
                deduplication_key: dedup_key.clone(),
                idempotency_key: exec_key,
                deadline_millis: effective_deadline_millis,
                max_response_body_bytes: self.settings.max_response_body_bytes(),
                framed_request_bytes: framed_bytes,
            },
        )
        .await;

        let response = match exchange_res {
            Ok(resp) => {
                accounting_guard.disarm();
                resp
            }
            Err(TransportExchangeError::TlsRejected { stage }) => {
                let recovered = release_pre_effect_custody(
                    &self.inner_deps.idempotency_store_deps,
                    &self.inner_deps.idempotency_store_call_params,
                    exec_key,
                    &dedup_key,
                    lease,
                    now_unix_millis,
                )
                .await;
                return Err(Self::finish_error(RelayerSubmissionError::new(
                    RelayerSubmissionErrorParams {
                        operation,
                        stage_idempotency_key: Some(stage_key),
                        cause: RelayerSubmissionCause::TlsChannelRejected {
                            stage,
                            profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                        },
                        outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                            unconsumed_signed_intent: recovered,
                        },
                    },
                )));
            }
            Err(TransportExchangeError::PreDispatchFault {
                stage,
                http_status_code,
                retry_after_seconds,
            }) => {
                let recovered = release_pre_effect_custody(
                    &self.inner_deps.idempotency_store_deps,
                    &self.inner_deps.idempotency_store_call_params,
                    exec_key,
                    &dedup_key,
                    lease,
                    now_unix_millis,
                )
                .await;
                emit_bound_or_deadline_warning(
                    operation,
                    RelayerSettingsField::RequestDeadlineMillis,
                    "pre_dispatch_transport_fault",
                );
                return Err(Self::finish_error(RelayerSubmissionError::new(
                    RelayerSubmissionErrorParams {
                        operation,
                        stage_idempotency_key: Some(stage_key),
                        cause: RelayerSubmissionCause::TransportFault {
                            stage,
                            http_status_code,
                            retry_after_seconds,
                            attempts_made: 1_u8,
                        },
                        outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                            recovery_action: PreEffectRecoveryAction::QueueUntilSponsorshipReturns,
                            unconsumed_signed_intent: recovered,
                        },
                    },
                )));
            }
            Err(TransportExchangeError::InFlightFault { stage }) => {
                accounting_guard.disarm();
                emit_bound_or_deadline_warning(
                    operation,
                    RelayerSettingsField::RequestDeadlineMillis,
                    "in_flight_ambiguous_fault",
                );
                return Err(Self::finish_error(RelayerSubmissionError::new(
                    RelayerSubmissionErrorParams {
                        operation,
                        stage_idempotency_key: Some(stage_key),
                        cause: RelayerSubmissionCause::TransportFault {
                            stage,
                            http_status_code: None,
                            retry_after_seconds: None,
                            attempts_made: 1_u8,
                        },
                        outcome: RelayerSubmissionErrorOutcome::AmbiguousInFlightFailure {
                            recovery_action:
                                AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
                        },
                    },
                )));
            }
        };

        let decoded = decode_relayer_wire_response(
            &RelayerWireDecodeDeps {},
            RelayerWireDecodeParams {
                operation,
                finality_mode: plan.finality_mode(),
                minimum_confirmation_tier: plan.minimum_confirmation_tier(),
                deduplication_key: dedup_key.clone(),
                max_response_body_bytes: self.settings.max_response_body_bytes(),
                max_sponsor_units: plan.max_sponsor_units().min(
                    self.settings
                        .liability_ceilings()
                        .max_per_intent_sponsor_units(),
                ),
                min_observed_at_unix_millis: now_unix_millis,
            },
            RelayerWireDecodePayload {
                http_status_code: response.http_status_code,
                raw_body: &response.raw_body,
            },
        )
        .map_err(Self::finish_error)?;

        let receipt = match decoded {
            RelayerWireResponse::Receipt(r) => r,
            RelayerWireResponse::Pending(_)
            | RelayerWireResponse::Absent(_)
            | RelayerWireResponse::ObservedRefusal(_) => {
                return Err(Self::finish_error(RelayerSubmissionError::new(
                    RelayerSubmissionErrorParams {
                        operation,
                        stage_idempotency_key: Some(stage_key),
                        cause: RelayerSubmissionCause::WireResponseRejected {
                            rejection: RelayerWireResponseRejection::UnexpectedEnvelopeShape,
                            http_status_code: Some(response.http_status_code),
                            observed_body_bytes: response.raw_body.len(),
                        },
                        outcome: RelayerSubmissionErrorOutcome::SettledPostEffectFailure {
                            recovery_action:
                                SettledPostEffectRecoveryAction::InspectObservedSettlement,
                        },
                    },
                )));
            }
        };

        let consumed_units = receipt
            .decode_receipt(SubmissionReceiptReceiptParams {
                accepted_form: receipt.form_descriptor(),
            })
            .map(|v| v.sponsorship_units_consumed)
            .unwrap_or(requested_units);

        commit_provisional_accounting(
            &self.accounting,
            CommitProvisionalParams {
                chain_id: dedup_key.chain_id().clone(),
                acting_identity: dedup_key.acting_identity().clone(),
                intent_nonce: dedup_key.intent_nonce(),
                deduplication_key: &dedup_key,
                consumed_units,
                now_unix_seconds,
                window_secs: self
                    .settings
                    .liability_ceilings()
                    .quota_window_duration_seconds(),
            },
        );

        emit_success_outcome(operation, "receipt");
        Ok(SubmissionOutput::Receipt(receipt))
    }
}
