//! `ResumeByKey` execution and `QueryReceipt` bounded retry-backoff loop for [`super::RelayerSubmissionAdapter`].

use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use submission_port::declaration::{
    SubmissionDeduplicationKey, SubmissionOperationKind, SubmissionPlanParameters,
};
use submission_port::error::{
    AmbiguousInFlightRecoveryAction, PreEffectRecoveryAction, SettledPostEffectRecoveryAction,
    ValueRefusalRecoveryAction,
};
use submission_port::port::{SubmissionKeyedRequest, SubmissionOutput, SubmissionPortReturn};

use crate::error::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams, RelayerTransportStage, RelayerWireResponseRejection,
};
use crate::settings::RelayerSettingsField;

use super::accounting::settle_provisional_reservation;
use super::interface::{
    RelayerSubmissionAdapter, RelayerWireDecodeDeps, RelayerWireDecodeParams,
    RelayerWireDecodePayload, RelayerWireResponse,
};
use super::invoke_ports::{
    read_wall_clock_unix_millis, tls_profile_matches_pin, wait_retry_backoff,
};
use super::telemetry::{emit_bound_or_deadline_warning, emit_retry_warning, emit_success_outcome};
use super::transport::{
    TransportExchangeError, TransportExchangeRequest, execute_transport_exchange,
};
use super::wire_decode::decode_relayer_wire_response;

impl RelayerSubmissionAdapter {
    pub(super) async fn invoke_resume_by_key(
        &self,
        plan: &SubmissionPlanParameters,
        exec_key: boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
        keyed: SubmissionKeyedRequest,
        effective_deadline_millis: u64,
    ) -> SubmissionPortReturn {
        let operation = plan.operation_kind();
        let stage_key = exec_key.into_stage_idempotency_key();

        if self
            .declaration
            .admits_tls_profile(&keyed.tls_profile)
            .is_err()
            || !tls_profile_matches_pin(
                &keyed.tls_profile,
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
                        profile_form: keyed.tls_profile.form_descriptor(),
                    },
                    outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                        unconsumed_signed_intent: None,
                    },
                },
            )));
        }

        let now_unix_millis = read_wall_clock_unix_millis(
            &self.inner_deps.clock_deps,
            self.inner_deps.clock_identifier,
            stage_key,
            operation,
        )
        .map_err(Self::finish_error)?;

        if operation == SubmissionOperationKind::QueryReceipt {
            return self
                .execute_query_receipt_with_retries(
                    plan,
                    keyed.deduplication_key,
                    exec_key,
                    now_unix_millis,
                    effective_deadline_millis,
                )
                .await;
        }

        let exchange_res = execute_transport_exchange(
            &self.transport,
            &self.settings,
            &self.inner_deps.signature_deps,
            TransportExchangeRequest {
                operation,
                #[cfg(any(test, feature = "test-support"))]
                finality_mode: plan.finality_mode(),
                #[cfg(any(test, feature = "test-support"))]
                deduplication_key: keyed.deduplication_key.clone(),
                idempotency_key: exec_key,
                deadline_millis: effective_deadline_millis,
                max_response_body_bytes: self.settings.max_response_body_bytes(),
                framed_request_bytes: Vec::new(),
            },
        )
        .await;

        let response = match exchange_res {
            Ok(resp) => resp,
            Err(TransportExchangeError::TlsRejected { stage }) => {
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
                            unconsumed_signed_intent: None,
                        },
                    },
                )));
            }
            Err(TransportExchangeError::PreDispatchFault {
                stage,
                http_status_code,
                retry_after_seconds,
            }) => {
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
                            unconsumed_signed_intent: None,
                        },
                    },
                )));
            }
            Err(TransportExchangeError::InFlightFault { stage }) => {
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
                deduplication_key: keyed.deduplication_key.clone(),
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

        if matches!(
            operation,
            SubmissionOperationKind::CompensateProvisional
                | SubmissionOperationKind::FinalizeProvisional
        ) {
            settle_provisional_reservation(&self.accounting, &keyed.deduplication_key);
        }

        emit_success_outcome(operation, "receipt");
        Ok(SubmissionOutput::Receipt(receipt))
    }

    async fn execute_query_receipt_with_retries(
        &self,
        plan: &SubmissionPlanParameters,
        deduplication_key: SubmissionDeduplicationKey,
        exec_key: boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
        now_unix_millis: u64,
        effective_deadline_millis: u64,
    ) -> SubmissionPortReturn {
        let stage_key = exec_key.into_stage_idempotency_key();
        let policy = self.settings.retry_backoff();
        let max_retries = policy.max_retry_attempts();
        let mut attempt: u8 = 0_u8;

        loop {
            let exchange_res = execute_transport_exchange(
                &self.transport,
                &self.settings,
                &self.inner_deps.signature_deps,
                TransportExchangeRequest {
                    operation: SubmissionOperationKind::QueryReceipt,
                    #[cfg(any(test, feature = "test-support"))]
                    finality_mode: plan.finality_mode(),
                    #[cfg(any(test, feature = "test-support"))]
                    deduplication_key: deduplication_key.clone(),
                    idempotency_key: exec_key,
                    deadline_millis: effective_deadline_millis,
                    max_response_body_bytes: self.settings.max_response_body_bytes(),
                    framed_request_bytes: Vec::new(),
                },
            )
            .await;

            let mut retryable_http: Option<u16> = None;

            match exchange_res {
                Ok(resp) => {
                    let decoded = decode_relayer_wire_response(
                        &RelayerWireDecodeDeps {},
                        RelayerWireDecodeParams {
                            operation: SubmissionOperationKind::QueryReceipt,
                            finality_mode: plan.finality_mode(),
                            minimum_confirmation_tier: plan.minimum_confirmation_tier(),
                            deduplication_key: deduplication_key.clone(),
                            max_response_body_bytes: self.settings.max_response_body_bytes(),
                            max_sponsor_units: plan.max_sponsor_units().min(
                                self.settings
                                    .liability_ceilings()
                                    .max_per_intent_sponsor_units(),
                            ),
                            min_observed_at_unix_millis: now_unix_millis,
                        },
                        RelayerWireDecodePayload {
                            http_status_code: resp.http_status_code,
                            raw_body: &resp.raw_body,
                        },
                    );
                    match decoded {
                        Ok(RelayerWireResponse::Receipt(r)) => {
                            emit_success_outcome(SubmissionOperationKind::QueryReceipt, "receipt");
                            return Ok(SubmissionOutput::Receipt(r));
                        }
                        Ok(RelayerWireResponse::Pending(p)) => {
                            emit_success_outcome(SubmissionOperationKind::QueryReceipt, "pending");
                            return Ok(SubmissionOutput::Pending(p));
                        }
                        Ok(RelayerWireResponse::Absent(a)) => {
                            emit_success_outcome(SubmissionOperationKind::QueryReceipt, "absent");
                            return Ok(SubmissionOutput::Absent(a));
                        }
                        Ok(RelayerWireResponse::ObservedRefusal(o)) => {
                            emit_success_outcome(
                                SubmissionOperationKind::QueryReceipt,
                                "observed_refusal",
                            );
                            return Ok(SubmissionOutput::ObservedRefusal(o));
                        }
                        Err(err) => {
                            if let RelayerSubmissionCause::TransportFault {
                                http_status_code, ..
                            } = err.cause()
                            {
                                retryable_http = *http_status_code;
                            } else {
                                return Err(Self::finish_error(err));
                            }
                        }
                    }
                }
                Err(TransportExchangeError::TlsRejected { stage }) => {
                    return Err(Self::finish_error(RelayerSubmissionError::new(
                        RelayerSubmissionErrorParams {
                            operation: SubmissionOperationKind::QueryReceipt,
                            stage_idempotency_key: Some(stage_key),
                            cause: RelayerSubmissionCause::TlsChannelRejected {
                                stage,
                                profile_form:
                                    TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                            },
                            outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                                unconsumed_signed_intent: None,
                            },
                        },
                    )));
                }
                Err(TransportExchangeError::PreDispatchFault {
                    http_status_code, ..
                }) => {
                    retryable_http = http_status_code;
                }
                Err(TransportExchangeError::InFlightFault { .. }) => {}
            }

            if let Some(delay_millis) = policy.backoff_delay_millis_for_attempt(attempt) {
                emit_retry_warning(
                    SubmissionOperationKind::QueryReceipt,
                    attempt,
                    max_retries,
                    delay_millis,
                );
                wait_retry_backoff(
                    &self.inner_deps.clock_deps,
                    self.inner_deps.clock_identifier,
                    stage_key,
                    attempt,
                    policy.initial_backoff_millis(),
                    policy.max_backoff_millis(),
                    max_retries,
                )
                .await
                .map_err(Self::finish_error)?;
                attempt = attempt.saturating_add(1_u8);
                continue;
            }
            let attempts_made = attempt.saturating_add(1_u8);
            emit_bound_or_deadline_warning(
                SubmissionOperationKind::QueryReceipt,
                RelayerSettingsField::MaxRetryAttempts,
                "retry_budget_exhausted",
            );
            return Err(Self::finish_error(RelayerSubmissionError::new(
                RelayerSubmissionErrorParams {
                    operation: SubmissionOperationKind::QueryReceipt,
                    stage_idempotency_key: Some(stage_key),
                    cause: RelayerSubmissionCause::TransportFault {
                        stage: RelayerTransportStage::RetryBudgetExhausted,
                        http_status_code: retryable_http,
                        retry_after_seconds: None,
                        attempts_made,
                    },
                    outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                        recovery_action: PreEffectRecoveryAction::QueueUntilSponsorshipReturns,
                        unconsumed_signed_intent: None,
                    },
                },
            )));
        }
    }
}
