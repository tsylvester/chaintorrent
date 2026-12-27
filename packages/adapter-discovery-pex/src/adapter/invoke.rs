//! Private clock/retry coordination and telemetry-instrumented `IDiscoveryPort::invoke`
//! execution for [`super::PexDiscoveryAdapter`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::call::{CallClockParams, CallClockPayload, read_clock, wait_clock_retry};
use clock_port::declaration::{
    ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockRequestProduct,
    ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampView,
    EncodeClockRequestParams, MAX_REPRESENTABLE_CLOCK_MILLIS, RetryBackoffDelayParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};
use clock_port::port::ClockInvocationEnvelope;
use discovery_port::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryQueryReceiptDescriptors,
    DiscoveryReceivedEnvelopeForms, accept_discovery,
};
use discovery_port::declaration::{
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryMemberCandidateBatch,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};
use discovery_port::port::{DiscoveryPortCallFuture, DiscoveryPortParams, IDiscoveryPort};
use protocol_products::swarm_locators::{BTIH_V1_BYTE_LENGTH, CandidatePeerProduct};

use crate::declaration::{PEX_DISCOVERY_IDENTIFIER, PEX_EFFECT_POSTURE};
use crate::error::{
    PexCallDeadlineExceededErrorParams, PexDiscoveryError, PexDiscoveryErrorKind,
    PexInnerClockErrorParams, PexProtocolRefusalReason, PexRecoveryAction,
};
use crate::settings::PexDiscoverySettingField;

use super::bencode::decode_ut_pex_message_impl;
use super::interface::{
    DecodeUtPexMessageParams, DecodeUtPexMessagePayload, PexDiscoveryAdapter,
    PexExchangeRoundOutput, PexExchangeRoundParams, PexExchangeRoundPayload,
};
use super::invoke_support::{
    build_candidate_batch, clock_receipt_refusal, decode_query_target, deterministic_jitter_millis,
    emit_discovery_error_event, emit_setting_bound_event, emit_setting_deadline_event,
    emit_setting_retry_event, encode_candidate_peer, hex_encode_bytes, map_composition_refusal,
};

impl PexDiscoveryAdapter {
    fn sample_monotonic_millis(
        &self,
        idempotency_key: StageIdempotencyKey,
    ) -> Result<u64, PexDiscoveryError> {
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::MonotonicSample,
            view: ClockRequestView::MonotonicSample,
        })
        .map_err(|_| clock_receipt_refusal(ClockOperationKind::MonotonicSample))?;

        let ts_product = read_clock(
            &self.clock_deps,
            CallClockParams {
                identifier: self.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: self.required_clock_scope,
                    requested_form: ClockRequestForm::MonotonicSample,
                },
            },
            CallClockPayload {
                idempotency_key,
                envelope: ClockInvocationEnvelope::Fresh(request),
            },
        )
        .map_err(|source| {
            PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
                operation: ClockOperationKind::MonotonicSample,
                source,
            })
        })?;

        let view = ts_product
            .decode_receipt(ClockTimestampForm::Monotonic)
            .map_err(|err| {
                PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
                    operation: ClockOperationKind::MonotonicSample,
                    source: ClockError::new(ClockErrorConstructorParams {
                        disposition: ClockDisposition::ValueRefusal,
                        cause: ClockErrorCause::from_member_error(err),
                    }),
                })
            })?;

        match view {
            ClockTimestampView::Monotonic { monotonic_millis } => Ok(monotonic_millis),
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. } => {
                Err(clock_receipt_refusal(ClockOperationKind::MonotonicSample))
            }
        }
    }

    async fn execute_round_with_retries(
        &self,
        span: &tracing::Span,
        idempotency_key: StageIdempotencyKey,
        btih: [u8; BTIH_V1_BYTE_LENGTH],
        round_index: u8,
        deadline_monotonic_millis: u64,
        now_monotonic_millis: &mut u64,
    ) -> Result<PexExchangeRoundOutput, PexDiscoveryError> {
        let mut attempt_index: u32 = 0;
        loop {
            let remaining_deadline_millis =
                deadline_monotonic_millis.saturating_sub(*now_monotonic_millis);
            let round_params = PexExchangeRoundParams {
                max_peer_fan_out: self.settings.max_peer_fan_out(),
                max_pex_message_bytes: self.settings.max_pex_message_bytes(),
                round_index,
                remaining_deadline_millis,
            };
            match self
                .exchange_transport
                .exchange_round(round_params, PexExchangeRoundPayload { btih })
                .await
            {
                Ok(output) => return Ok(output),
                Err(pex_err) => {
                    let is_retryable = pex_err.kind() == PexDiscoveryErrorKind::SocketTransport
                        && pex_err.recovery_action()
                            == PexRecoveryAction::RetryWithinBackoffCeiling;
                    let Some(bounds) = self.retry_backoff_bounds else {
                        return Err(pex_err);
                    };
                    if !is_retryable
                        || attempt_index >= u32::from(self.settings.max_retry_attempts())
                    {
                        return Err(pex_err);
                    }

                    *now_monotonic_millis = self.sample_monotonic_millis(idempotency_key)?;
                    if *now_monotonic_millis >= deadline_monotonic_millis {
                        emit_setting_deadline_event(span, self.settings.call_deadline_millis());
                        return Err(PexDiscoveryError::call_deadline_exceeded(
                            PexCallDeadlineExceededErrorParams {
                                deadline_millis: self.settings.call_deadline_millis(),
                            },
                        ));
                    }

                    let jitter_millis =
                        deterministic_jitter_millis(idempotency_key, attempt_index, bounds);
                    let computed_wait_millis = bounds
                        .compute_backoff_delay(RetryBackoffDelayParams {
                            attempt_index,
                            jitter_millis,
                        })
                        .map_err(|_| clock_receipt_refusal(ClockOperationKind::RetryBackoffWait))?;

                    let wait_exceeds_deadline = now_monotonic_millis
                        .checked_add(computed_wait_millis)
                        .is_none_or(|end| end > deadline_monotonic_millis);
                    if wait_exceeds_deadline {
                        emit_setting_deadline_event(span, self.settings.call_deadline_millis());
                        return Err(PexDiscoveryError::call_deadline_exceeded(
                            PexCallDeadlineExceededErrorParams {
                                deadline_millis: self.settings.call_deadline_millis(),
                            },
                        ));
                    }

                    emit_setting_retry_event(
                        span,
                        attempt_index,
                        self.settings.max_retry_attempts(),
                        self.settings.retry_backoff_ceiling_millis(),
                    );

                    let wait_request = ClockRequestProduct::encode(EncodeClockRequestParams {
                        form: ClockRequestForm::RetryBackoffWait(bounds),
                        view: ClockRequestView::RetryBackoffWait {
                            attempt_index,
                            jitter_millis,
                            computed_wait_millis,
                        },
                    })
                    .map_err(|_| clock_receipt_refusal(ClockOperationKind::RetryBackoffWait))?;

                    let wait_ts = wait_clock_retry(
                        &self.clock_deps,
                        CallClockParams {
                            identifier: self.clock_identifier,
                            plan_params: ClockStagePlanParams {
                                required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                                requested_form: ClockRequestForm::RetryBackoffWait(bounds),
                            },
                        },
                        CallClockPayload {
                            idempotency_key,
                            envelope: ClockInvocationEnvelope::Fresh(wait_request),
                        },
                    )
                    .await
                    .map_err(|source| {
                        PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
                            operation: ClockOperationKind::RetryBackoffWait,
                            source,
                        })
                    })?;

                    let wait_view = wait_ts
                        .decode_receipt(ClockTimestampForm::RetryWindowCompleted(bounds))
                        .map_err(|err| {
                            PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
                                operation: ClockOperationKind::RetryBackoffWait,
                                source: ClockError::new(ClockErrorConstructorParams {
                                    disposition: ClockDisposition::ValueRefusal,
                                    cause: ClockErrorCause::from_member_error(err),
                                }),
                            })
                        })?;
                    match wait_view {
                        ClockTimestampView::RetryWindowCompleted {
                            completed_monotonic_millis,
                            ..
                        } => {
                            *now_monotonic_millis = completed_monotonic_millis;
                        }
                        ClockTimestampView::WallClock { .. }
                        | ClockTimestampView::Monotonic { .. }
                        | ClockTimestampView::FreshnessEvaluated { .. } => {
                            return Err(clock_receipt_refusal(
                                ClockOperationKind::RetryBackoffWait,
                            ));
                        }
                    }

                    attempt_index = attempt_index.saturating_add(1);
                }
            }
        }
    }

    async fn invoke_inner(
        &self,
        span: &tracing::Span,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> Result<DiscoveryMemberCandidateBatch, DiscoveryError> {
        let idempotency_key = payload.idempotency_key;
        let query = match payload.envelope {
            DiscoveryInvocationEnvelope::ResumeByKey => {
                return Err(DiscoveryError::from_refusal_detail(
                    DiscoveryRefusalDetailErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: Some(PEX_DISCOVERY_IDENTIFIER),
                        detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                            idempotency_key,
                            effect_posture: PEX_EFFECT_POSTURE,
                        },
                    },
                ));
            }
            DiscoveryInvocationEnvelope::Fresh(query) => query,
        };

        if !params.plan_params.includes_source(PEX_DISCOVERY_IDENTIFIER) {
            return Err(DiscoveryError::from_refusal_detail(
                DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(PEX_DISCOVERY_IDENTIFIER),
                    detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                        identifier: PEX_DISCOVERY_IDENTIFIER,
                    },
                },
            ));
        }

        let received_locator_forms = query.locators().iter().map(|loc| loc.form()).collect();
        let accepted = accept_discovery(
            &AcceptDiscoveryDeps,
            AcceptDiscoveryParams {
                declarations: DiscoveryAcceptanceDeclarations::SingleMember(
                    self.declaration.clone(),
                ),
                stage_plan_params: params.plan_params,
                seeder_map_chain_service: None,
            },
            AcceptDiscoveryPayload {
                query_form: query.query_form(),
                mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors {
                    idempotency_scope: idempotency_key.scope_kind(),
                    envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh {
                        declared_query_form: query.query_form(),
                        received_locator_forms,
                    },
                }),
            },
        )
        .map_err(|refusal| map_composition_refusal(refusal, query.query_form(), idempotency_key))?;

        let expected_member_output_form = *accepted
            .member_output_forms
            .get(&PEX_DISCOVERY_IDENTIFIER)
            .ok_or_else(|| {
                DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(PEX_DISCOVERY_IDENTIFIER),
                    detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                        identifier: PEX_DISCOVERY_IDENTIFIER,
                    },
                })
            })?;
        let effective_limit = accepted
            .effective_member_candidate_limits
            .get(&PEX_DISCOVERY_IDENTIFIER)
            .copied()
            .unwrap_or(0);

        let (expected_root, btih) = decode_query_target(&query)?;

        let start_monotonic_millis = self
            .sample_monotonic_millis(idempotency_key)
            .map_err(PexDiscoveryError::into_discovery_error)?;
        let deadline_monotonic_millis = start_monotonic_millis
            .checked_add(self.settings.call_deadline_millis())
            .map_or(MAX_REPRESENTABLE_CLOCK_MILLIS, |sum| {
                sum.min(MAX_REPRESENTABLE_CLOCK_MILLIS)
            });

        let mut now_monotonic_millis = start_monotonic_millis;
        let mut candidates: Vec<CandidatePeerProduct> = Vec::new();
        let mut rounds_completed: u8 = 0;

        for round_index in 0..self.settings.max_observation_rounds() {
            if round_index > 0 {
                now_monotonic_millis = self
                    .sample_monotonic_millis(idempotency_key)
                    .map_err(PexDiscoveryError::into_discovery_error)?;
            }
            if now_monotonic_millis >= deadline_monotonic_millis {
                emit_setting_deadline_event(span, self.settings.call_deadline_millis());
                return Err(PexDiscoveryError::call_deadline_exceeded(
                    PexCallDeadlineExceededErrorParams {
                        deadline_millis: self.settings.call_deadline_millis(),
                    },
                )
                .into_discovery_error());
            }

            let round_output = self
                .execute_round_with_retries(
                    span,
                    idempotency_key,
                    btih,
                    round_index,
                    deadline_monotonic_millis,
                    &mut now_monotonic_millis,
                )
                .await
                .map_err(PexDiscoveryError::into_discovery_error)?;

            rounds_completed = rounds_completed.saturating_add(1);

            if round_output.contacted_partner_count >= self.settings.max_peer_fan_out() {
                emit_setting_bound_event(
                    span,
                    PexDiscoverySettingField::MaxPeerFanOut,
                    u64::from(round_output.contacted_partner_count),
                );
            }

            if round_output.raw_frames.is_empty() {
                break;
            }

            for raw_frame in &round_output.raw_frames {
                let decoded = decode_ut_pex_message_impl(
                    DecodeUtPexMessageParams {
                        max_pex_message_bytes: self.settings.max_pex_message_bytes(),
                    },
                    DecodeUtPexMessagePayload { raw_frame },
                )
                .map_err(|framing_err| {
                    if framing_err.protocol_refusal_reason()
                        == Some(PexProtocolRefusalReason::FrameExceedsMaxByteLength)
                    {
                        emit_setting_bound_event(
                            span,
                            PexDiscoverySettingField::MaxPexMessageBytes,
                            u64::from(self.settings.max_pex_message_bytes()),
                        );
                    }
                    framing_err.into_discovery_error()
                })?;

                for endpoint in decoded {
                    if candidates.len() >= effective_limit {
                        break;
                    }
                    let product = encode_candidate_peer(
                        expected_member_output_form,
                        expected_root,
                        endpoint,
                    )?;
                    candidates.push(product);
                }
            }

            if candidates.len() >= effective_limit {
                break;
            }
        }

        if rounds_completed == self.settings.max_observation_rounds() {
            emit_setting_bound_event(
                span,
                PexDiscoverySettingField::MaxObservationRounds,
                u64::from(rounds_completed),
            );
        }
        if candidates.len() == effective_limit {
            emit_setting_bound_event(
                span,
                PexDiscoverySettingField::MaxCandidatesPerQuery,
                u64::try_from(candidates.len()).unwrap_or(u64::MAX),
            );
        }

        let batch = build_candidate_batch(expected_member_output_form, candidates)?;

        span.in_scope(|| {
            tracing::info!(
                target: "adapter_discovery_pex::adapter",
                outcome = "ok",
                candidate_count = batch.candidates().len(),
                rounds_completed = rounds_completed,
                "pex discovery invocation completed",
            );
        });
        Ok(batch)
    }
}

impl IDiscoveryPort for PexDiscoveryAdapter {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        Box::pin(async move {
            let run_key = hex_encode_bytes(payload.idempotency_key.correlation_id());
            let stage_id = hex_encode_bytes(payload.idempotency_key.stage_identity_digest());
            let idempotency_scope = payload.idempotency_key.scope_kind().name();
            let span = tracing::info_span!(
                target: "adapter_discovery_pex::adapter",
                "discovery_pex_invoke",
                run_key = %run_key,
                stage_id = %stage_id,
                idempotency_scope = idempotency_scope,
                member_id = PEX_DISCOVERY_IDENTIFIER.name(),
            );
            let outcome = self.invoke_inner(&span, params, payload).await;
            if let Err(ref error) = outcome {
                emit_discovery_error_event(&span, error);
            }
            outcome
        })
    }
}
