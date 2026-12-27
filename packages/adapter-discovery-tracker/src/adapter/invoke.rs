//! Construction, accessors, and `IDiscoveryPort` implementation for [`TrackerDiscoveryAdapter`]
//! over non-blocking TCP/UDP tracker announces and split `clock-port/call` operations
//! (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::call::{CallClockParams, CallClockPayload, read_clock, wait_clock_retry};
use clock_port::declaration::{
    ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockRequestProduct,
    ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampView,
    EncodeClockRequestParams, RetryBackoffBounds, RetryBackoffDelayParams,
};
use clock_port::error::ClockProductSlot;
use clock_port::port::ClockInvocationEnvelope;
use discovery_port::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryQueryReceiptDescriptors,
    DiscoveryReceivedEnvelopeForms, accept_discovery,
};
use discovery_port::declaration::{
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchConstructorParams, DiscoveryMemberOutputForm,
};
use discovery_port::error::DiscoveryRefusalDetail;
use discovery_port::port::{
    DiscoveryPortCallFuture, DiscoveryPortParams, DiscoveryPortReturn, IDiscoveryPort,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerProduct, CandidatePeerProductConstructorParams,
    CandidatePeerView, DiscoverySourceId, SwarmLocatorProduct,
};
use tracing::Instrument as _;

use crate::error::{
    TrackerCallDeadlineErrorParams, TrackerDiscoveryError, TrackerDiscoveryErrorKind,
    TrackerInnerClockErrorParams, TrackerProtocolScheme, TrackerSocketStage,
    TrackerSocketTransportErrorParams, TrackerTargetRefusalErrorParams, TrackerTargetRefusalReason,
};
use crate::settings::{TrackerDiscoverySettingField, TrackerEndpointScheme};

use super::acceptance_map::{
    decode_and_verify_query_locators, map_acceptance_refusal, tracker_refusal,
};
use super::ctor::{clock_receipt_refusal, scheme_to_protocol};
use super::interface::{TRACKER_BTIH_V1_BYTE_LENGTH, TrackerDiscoveryAdapter};
use super::telemetry::{
    InvocationSpanFields, emit_bound_reached, emit_deadline_elapsed, emit_outcome_ok,
    emit_outcome_refusal_err, emit_outcome_tracker_err, emit_retry_backoff, invocation_span,
};
use super::transport::UdpAnnounceParams;

impl TrackerDiscoveryAdapter {
    fn sample_monotonic_millis(
        &self,
        idempotency_key: StageIdempotencyKey,
    ) -> Result<u64, TrackerDiscoveryError> {
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::MonotonicSample,
            view: ClockRequestView::MonotonicSample,
        })
        .map_err(|_| {
            clock_receipt_refusal(
                ClockOperationKind::MonotonicSample,
                ClockProductSlot::TimestampOutput,
            )
        })?;

        let ts_product = read_clock(
            &self.clock_deps,
            CallClockParams {
                identifier: self.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
                    requested_form: ClockRequestForm::MonotonicSample,
                },
            },
            CallClockPayload {
                idempotency_key,
                envelope: ClockInvocationEnvelope::Fresh(request),
            },
        )
        .map_err(|source| {
            TrackerDiscoveryError::inner_clock_failure(TrackerInnerClockErrorParams {
                operation: ClockOperationKind::MonotonicSample,
                source,
            })
        })?;

        let decoded = ts_product
            .decode_receipt(ClockTimestampForm::Monotonic)
            .map_err(|_| {
                clock_receipt_refusal(
                    ClockOperationKind::MonotonicSample,
                    ClockProductSlot::TimestampOutput,
                )
            })?;
        match decoded {
            ClockTimestampView::Monotonic { monotonic_millis } => Ok(monotonic_millis),
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. } => Err(clock_receipt_refusal(
                ClockOperationKind::MonotonicSample,
                ClockProductSlot::TimestampOutput,
            )),
        }
    }

    pub(super) fn enforce_deadline(
        &self,
        idempotency_key: StageIdempotencyKey,
        deadline_monotonic_millis: u64,
        scheme: TrackerProtocolScheme,
        endpoint_index: usize,
    ) -> Result<u64, TrackerDiscoveryError> {
        let now_monotonic_millis = self.sample_monotonic_millis(idempotency_key)?;
        if now_monotonic_millis >= deadline_monotonic_millis {
            let deadline_millis = self.settings.call_deadline_millis();
            emit_deadline_elapsed(scheme, endpoint_index, deadline_millis);
            return Err(TrackerDiscoveryError::call_deadline_exceeded(
                TrackerCallDeadlineErrorParams {
                    scheme,
                    endpoint_index,
                    deadline_millis,
                },
            ));
        }
        Ok(now_monotonic_millis)
    }

    async fn await_retry_backoff(
        &self,
        idempotency_key: StageIdempotencyKey,
        retry_bounds: RetryBackoffBounds,
        attempt_index: u32,
    ) -> Result<u64, TrackerDiscoveryError> {
        let wait_millis = retry_bounds
            .compute_backoff_delay(RetryBackoffDelayParams {
                attempt_index,
                jitter_millis: 0,
            })
            .map_err(|_| {
                clock_receipt_refusal(
                    ClockOperationKind::RetryBackoffWait,
                    ClockProductSlot::TimestampOutput,
                )
            })?;

        emit_retry_backoff(
            self.settings.retry_initial_backoff_millis(),
            self.settings.retry_backoff_ceiling_millis(),
            self.settings.max_retry_attempts(),
            attempt_index,
            wait_millis,
        );

        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::RetryBackoffWait(retry_bounds),
            view: ClockRequestView::RetryBackoffWait {
                attempt_index,
                jitter_millis: 0,
                computed_wait_millis: wait_millis,
            },
        })
        .map_err(|_| {
            clock_receipt_refusal(
                ClockOperationKind::RetryBackoffWait,
                ClockProductSlot::TimestampOutput,
            )
        })?;

        let ts_product = wait_clock_retry(
            &self.clock_deps,
            CallClockParams {
                identifier: self.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                    requested_form: ClockRequestForm::RetryBackoffWait(retry_bounds),
                },
            },
            CallClockPayload {
                idempotency_key,
                envelope: ClockInvocationEnvelope::Fresh(request),
            },
        )
        .await
        .map_err(|source| {
            TrackerDiscoveryError::inner_clock_failure(TrackerInnerClockErrorParams {
                operation: ClockOperationKind::RetryBackoffWait,
                source,
            })
        })?;

        let decoded = ts_product
            .decode_receipt(ClockTimestampForm::RetryWindowCompleted(retry_bounds))
            .map_err(|_| {
                clock_receipt_refusal(
                    ClockOperationKind::RetryBackoffWait,
                    ClockProductSlot::TimestampOutput,
                )
            })?;
        match decoded {
            ClockTimestampView::RetryWindowCompleted {
                completed_monotonic_millis,
                ..
            } => Ok(completed_monotonic_millis),
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::Monotonic { .. }
            | ClockTimestampView::FreshnessEvaluated { .. } => Err(clock_receipt_refusal(
                ClockOperationKind::RetryBackoffWait,
                ClockProductSlot::TimestampOutput,
            )),
        }
    }

    async fn execute_tracker_announces(
        &self,
        idempotency_key: StageIdempotencyKey,
        info_hash: [u8; TRACKER_BTIH_V1_BYTE_LENGTH],
        effective_limit: usize,
    ) -> Result<(Vec<CandidatePeerEndpoint>, u8), TrackerDiscoveryError> {
        let all_urls = self.settings.tracker_urls();
        let Some(first_url) = all_urls.first() else {
            return Err(TrackerDiscoveryError::target_refusal(
                TrackerTargetRefusalErrorParams {
                    reason: TrackerTargetRefusalReason::NoAdmittedTrackerEndpoints,
                },
            ));
        };
        let first_scheme = scheme_to_protocol(first_url.scheme());

        let start_monotonic_millis = self.sample_monotonic_millis(idempotency_key)?;
        let deadline_monotonic_millis =
            start_monotonic_millis.saturating_add(self.settings.call_deadline_millis());

        let fan_out = usize::from(self.settings.announce_fan_out());
        if all_urls.len() > fan_out {
            emit_bound_reached(
                TrackerDiscoverySettingField::AnnounceFanOut,
                fan_out,
                all_urls.len(),
            );
        }
        let target_urls = &all_urls[..all_urls.len().min(fan_out)];
        let max_retries = self.settings.max_retry_attempts();
        let mut attempts_completed: u8 = 0;
        let mut last_error: Option<TrackerDiscoveryError> = None;

        for attempt_index in 0..=max_retries {
            self.enforce_deadline(idempotency_key, deadline_monotonic_millis, first_scheme, 0)?;

            let mut collected_peers = Vec::new();
            let mut any_succeeded = false;
            let mut saw_socket_transport_error = false;
            last_error = None;

            for (endpoint_index, url) in target_urls.iter().enumerate() {
                let endpoint_scheme = scheme_to_protocol(url.scheme());
                let endpoint_now_monotonic_millis = self.enforce_deadline(
                    idempotency_key,
                    deadline_monotonic_millis,
                    endpoint_scheme,
                    endpoint_index,
                )?;
                let outcome = match url.scheme() {
                    TrackerEndpointScheme::Http => {
                        self.announce_http_endpoint(url, endpoint_index, info_hash, effective_limit)
                            .await
                    }
                    TrackerEndpointScheme::Udp => {
                        self.announce_udp_endpoint(UdpAnnounceParams {
                            url,
                            endpoint_index,
                            attempt_index,
                            info_hash,
                            effective_limit,
                            idempotency_key,
                            initial_monotonic_millis: endpoint_now_monotonic_millis,
                            deadline_monotonic_millis,
                        })
                        .await
                    }
                };
                match outcome {
                    Ok(mut peers) => {
                        any_succeeded = true;
                        collected_peers.append(&mut peers);
                    }
                    Err(err) => match err.kind() {
                        TrackerDiscoveryErrorKind::InnerClockFailure
                        | TrackerDiscoveryErrorKind::CallDeadlineExceeded => {
                            return Err(err);
                        }
                        TrackerDiscoveryErrorKind::SocketTransport => {
                            saw_socket_transport_error = true;
                            last_error = Some(err);
                        }
                        TrackerDiscoveryErrorKind::ProtocolResponse
                        | TrackerDiscoveryErrorKind::TargetRefusal => {
                            if !saw_socket_transport_error {
                                last_error = Some(err);
                            }
                        }
                    },
                }
            }

            attempts_completed = attempts_completed.saturating_add(1);
            if any_succeeded {
                return Ok((collected_peers, attempts_completed));
            }
            if !saw_socket_transport_error && let Some(err) = last_error {
                return Err(err);
            }

            if attempt_index < max_retries {
                self.enforce_deadline(idempotency_key, deadline_monotonic_millis, first_scheme, 0)?;
                if let Some(retry_bounds) = self.retry_bounds {
                    let completed_monotonic_millis = self
                        .await_retry_backoff(
                            idempotency_key,
                            retry_bounds,
                            u32::from(attempt_index),
                        )
                        .await?;
                    if completed_monotonic_millis >= deadline_monotonic_millis {
                        let deadline_millis = self.settings.call_deadline_millis();
                        emit_deadline_elapsed(first_scheme, 0, deadline_millis);
                        return Err(TrackerDiscoveryError::call_deadline_exceeded(
                            TrackerCallDeadlineErrorParams {
                                scheme: first_scheme,
                                endpoint_index: 0,
                                deadline_millis,
                            },
                        ));
                    }
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                scheme: first_scheme,
                stage: TrackerSocketStage::Receive,
                endpoint_index: 0,
            })
        }))
    }

    async fn invoke_inner(
        &self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortReturn {
        let query = match payload.envelope {
            DiscoveryInvocationEnvelope::ResumeByKey => {
                let err = tracker_refusal(DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                    idempotency_key: payload.idempotency_key,
                    effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                });
                emit_outcome_refusal_err(&err);
                return Err(err);
            }
            DiscoveryInvocationEnvelope::Fresh(query) => query,
        };

        let received_locator_forms = query
            .locators()
            .iter()
            .map(SwarmLocatorProduct::form)
            .collect();
        let accepted = match accept_discovery(
            &AcceptDiscoveryDeps,
            AcceptDiscoveryParams {
                declarations: DiscoveryAcceptanceDeclarations::SingleMember(
                    self.member_declaration.clone(),
                ),
                stage_plan_params: params.plan_params.clone(),
                seeder_map_chain_service: None,
            },
            AcceptDiscoveryPayload {
                query_form: query.query_form(),
                mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors {
                    idempotency_scope: payload.idempotency_key.scope_kind(),
                    envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh {
                        declared_query_form: query.query_form(),
                        received_locator_forms,
                    },
                }),
            },
        ) {
            Ok(accepted) => accepted,
            Err(refusal) => {
                let err =
                    map_acceptance_refusal(refusal, query.query_form(), payload.idempotency_key);
                emit_outcome_refusal_err(&err);
                return Err(err);
            }
        };

        let target = match decode_and_verify_query_locators(&query) {
            Ok(target) => target,
            Err(err) => {
                emit_outcome_refusal_err(&err);
                return Err(err);
            }
        };

        let effective_limit = self
            .member_declaration
            .max_candidates_per_query()
            .min(params.plan_params.max_candidates_per_source());
        let expected_output_form = accepted
            .member_output_forms
            .get(&DiscoveryIdentifier::Tracker)
            .copied()
            .unwrap_or(DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Tracker,
                scheme_id: target.expected_object_root.scheme_id(),
                codec_kind: params.plan_params.output_codec_kind(),
            });

        let (mut raw_peers, attempts_completed) = match self
            .execute_tracker_announces(payload.idempotency_key, target.info_hash, effective_limit)
            .await
        {
            Ok(result) => result,
            Err(tracker_err) => {
                emit_outcome_tracker_err(&tracker_err);
                return Err(tracker_err.into_discovery_error());
            }
        };

        if raw_peers.len() > effective_limit {
            emit_bound_reached(
                TrackerDiscoverySettingField::MaxCandidatesPerQuery,
                effective_limit,
                raw_peers.len(),
            );
            raw_peers.truncate(effective_limit);
        }

        let candidate_form = expected_output_form.candidate_peer_form();
        let mut candidates = Vec::with_capacity(raw_peers.len());
        for endpoint in raw_peers {
            let candidate = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                form: candidate_form,
                view: CandidatePeerView {
                    source_id: DiscoverySourceId::Tracker,
                    object_root: target.expected_object_root,
                    endpoint,
                },
            })
            .map_err(|err| {
                let disc_err = tracker_refusal(DiscoveryRefusalDetail::SwarmLocators(err));
                emit_outcome_refusal_err(&disc_err);
                disc_err
            })?;
            candidates.push(candidate);
        }

        let batch = DiscoveryMemberCandidateBatch::try_new(
            DiscoveryMemberCandidateBatchConstructorParams {
                output_form: expected_output_form,
                candidates,
            },
        )
        .map_err(|err| {
            let disc_err = tracker_refusal(DiscoveryRefusalDetail::Declaration(err));
            emit_outcome_refusal_err(&disc_err);
            disc_err
        })?;

        emit_outcome_ok(
            batch.candidates().len(),
            effective_limit,
            attempts_completed,
        );
        Ok(batch)
    }
}

impl IDiscoveryPort for TrackerDiscoveryAdapter {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        let span = invocation_span(InvocationSpanFields {
            idempotency_scope: payload.idempotency_key.scope_kind(),
            output_codec: params.plan_params.output_codec_kind(),
            admitted_peer_policy: params.plan_params.admitted_peer_policy(),
        });
        Box::pin(self.invoke_inner(params, payload).instrument(span))
    }
}
