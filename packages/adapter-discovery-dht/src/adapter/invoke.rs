//! `IDiscoveryPort` implementation for [`DhtDiscoveryAdapter`] over non-blocking
//! `tokio::net::UdpSocket` KRPC `get_peers` datagrams and split `clock-port/call` operations
//! (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).

use std::io::ErrorKind;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::call::{CallClockParams, CallClockPayload, read_clock, wait_clock_retry};
use clock_port::declaration::{
    ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockRequestProduct,
    ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampView,
    EncodeClockRequestParams, RetryBackoffBounds, RetryBackoffDelayParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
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
use tokio::net::UdpSocket;
use tracing::Instrument as _;

use crate::error::{
    DhtBootstrapUnreachableErrorParams, DhtCallDeadlineExpiredErrorParams,
    DhtClockDependencyErrorParams, DhtDiscoveryError, DhtKrpcProtocolRefusalErrorParams,
    DhtKrpcRefusalReason, DhtRetryBudgetExhaustedErrorParams, DhtSocketErrorKind, DhtSocketPhase,
    DhtUdpSocketIoErrorParams,
};
use crate::settings::DhtDiscoverySettingField;

use super::acceptance_map::{
    decode_and_verify_query_locators, dht_refusal, map_acceptance_refusal,
};
use super::interface::{
    DHT_KRPC_INFO_HASH_BYTES, DHT_KRPC_TRANSACTION_ID_BYTES, DhtDiscoveryAdapter,
};
use super::krpc::{KrpcResponseOutcome, decode_krpc_response, encode_get_peers_query};
use super::telemetry::{
    InvocationSpanFields, emit_bound_reached, emit_deadline_elapsed, emit_outcome_dht_err,
    emit_outcome_ok, emit_outcome_refusal_err, emit_retry_backoff, invocation_span,
};

const MAX_NONBLOCKING_RECV_POLLS: usize = 4_096_usize;
const OS_YIELD_POLL_STRIDE: usize = 16_usize;
const WSAEMSGSIZE_RAW_OS_CODE: i32 = 10_040_i32;

fn is_retryable_socket_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::TimedOut
            | ErrorKind::Interrupted
            | ErrorKind::NetworkUnreachable
            | ErrorKind::ConnectionReset
    )
}

fn derive_tx_id(
    attempt_index: u8,
    endpoint_index: usize,
    info_hash: [u8; DHT_KRPC_INFO_HASH_BYTES],
) -> [u8; DHT_KRPC_TRANSACTION_ID_BYTES] {
    let endpoint_byte = u8::try_from(endpoint_index).unwrap_or(u8::MAX);
    [
        info_hash[0] ^ attempt_index.wrapping_mul(17),
        info_hash[1] ^ endpoint_byte.wrapping_add(1),
    ]
}

fn unexpected_clock_output_error(operation: ClockOperationKind) -> DhtDiscoveryError {
    DhtDiscoveryError::from_clock_error(DhtClockDependencyErrorParams {
        operation,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::TimestampOutput,
            }),
        }),
    })
}

impl DhtDiscoveryAdapter {
    fn sample_monotonic_millis(
        &self,
        idempotency_key: StageIdempotencyKey,
    ) -> Result<u64, DhtDiscoveryError> {
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::MonotonicSample,
            view: ClockRequestView::MonotonicSample,
        })
        .map_err(|_| unexpected_clock_output_error(ClockOperationKind::MonotonicSample))?;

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
            DhtDiscoveryError::from_clock_error(DhtClockDependencyErrorParams {
                operation: ClockOperationKind::MonotonicSample,
                source,
            })
        })?;

        let decoded = ts_product
            .decode_receipt(ClockTimestampForm::Monotonic)
            .map_err(|_| unexpected_clock_output_error(ClockOperationKind::MonotonicSample))?;
        match decoded {
            ClockTimestampView::Monotonic { monotonic_millis } => Ok(monotonic_millis),
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. } => Err(
                unexpected_clock_output_error(ClockOperationKind::MonotonicSample),
            ),
        }
    }

    fn enforce_deadline(
        &self,
        idempotency_key: StageIdempotencyKey,
        deadline_monotonic_millis: u64,
        attempts_completed: u8,
    ) -> Result<u64, DhtDiscoveryError> {
        let now_monotonic_millis = self.sample_monotonic_millis(idempotency_key)?;
        if now_monotonic_millis >= deadline_monotonic_millis {
            let deadline_millis = self.declaration.call_deadline_millis();
            emit_deadline_elapsed(deadline_millis, attempts_completed);
            return Err(DhtDiscoveryError::from_call_deadline_expired(
                DhtCallDeadlineExpiredErrorParams {
                    deadline_millis,
                    attempts_completed,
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
    ) -> Result<u64, DhtDiscoveryError> {
        let wait_millis = retry_bounds
            .compute_backoff_delay(RetryBackoffDelayParams {
                attempt_index,
                jitter_millis: 0,
            })
            .map_err(|_| unexpected_clock_output_error(ClockOperationKind::RetryBackoffWait))?;

        emit_retry_backoff(
            self.declaration.retry_initial_backoff_millis(),
            self.declaration.retry_backoff_ceiling_millis(),
            self.declaration.max_retry_attempts(),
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
        .map_err(|_| unexpected_clock_output_error(ClockOperationKind::RetryBackoffWait))?;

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
            DhtDiscoveryError::from_clock_error(DhtClockDependencyErrorParams {
                operation: ClockOperationKind::RetryBackoffWait,
                source,
            })
        })?;

        let decoded = ts_product
            .decode_receipt(ClockTimestampForm::RetryWindowCompleted(retry_bounds))
            .map_err(|_| unexpected_clock_output_error(ClockOperationKind::RetryBackoffWait))?;
        match decoded {
            ClockTimestampView::RetryWindowCompleted {
                completed_monotonic_millis,
                ..
            } => Ok(completed_monotonic_millis),
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::Monotonic { .. }
            | ClockTimestampView::FreshnessEvaluated { .. } => Err(unexpected_clock_output_error(
                ClockOperationKind::RetryBackoffWait,
            )),
        }
    }

    async fn execute_krpc_lookup(
        &self,
        idempotency_key: StageIdempotencyKey,
        info_hash: [u8; DHT_KRPC_INFO_HASH_BYTES],
    ) -> Result<(Vec<CandidatePeerEndpoint>, u8), DhtDiscoveryError> {
        let start_monotonic_millis = self.sample_monotonic_millis(idempotency_key)?;
        let deadline_monotonic_millis =
            start_monotonic_millis.saturating_add(self.declaration.call_deadline_millis());

        let socket = UdpSocket::bind(self.socket_binding.bind_addr())
            .await
            .map_err(|io_err| {
                DhtDiscoveryError::from_udp_socket_io(DhtUdpSocketIoErrorParams {
                    phase: DhtSocketPhase::Bind,
                    io_kind: DhtSocketErrorKind::from_io_error_kind(io_err.kind()),
                    raw_os_code: io_err.raw_os_error(),
                })
            })?;

        let all_bootstraps = self.socket_binding.bootstrap_addrs();
        let fan_out = usize::from(self.declaration.query_fan_out());
        if all_bootstraps.len() > fan_out {
            emit_bound_reached(
                DhtDiscoverySettingField::QueryFanOut,
                fan_out,
                all_bootstraps.len(),
            );
        }
        let target_bootstraps = &all_bootstraps[..all_bootstraps.len().min(fan_out)];
        let max_datagram_bytes = usize::from(self.declaration.max_udp_datagram_bytes());
        let mut recv_buf = vec![0_u8; max_datagram_bytes.saturating_add(1)];

        let max_retries = self.declaration.max_retry_attempts();
        let mut attempts_completed: u8 = 0;
        let mut saw_retryable_io_error = false;
        let mut saw_remote_krpc_error = false;

        for attempt_index in 0..=max_retries {
            self.enforce_deadline(
                idempotency_key,
                deadline_monotonic_millis,
                attempts_completed,
            )?;

            let mut expected_tx_ids = Vec::with_capacity(target_bootstraps.len());
            for (endpoint_idx, bootstrap_addr) in target_bootstraps.iter().enumerate() {
                let tx_id = derive_tx_id(attempt_index, endpoint_idx, info_hash);
                let query_bytes = encode_get_peers_query(tx_id, info_hash);
                match socket.send_to(&query_bytes, bootstrap_addr).await {
                    Ok(_) => expected_tx_ids.push(tx_id),
                    Err(io_err) if is_retryable_socket_error(io_err.kind()) => {
                        saw_retryable_io_error = true;
                    }
                    Err(io_err) => {
                        return Err(DhtDiscoveryError::from_udp_socket_io(
                            DhtUdpSocketIoErrorParams {
                                phase: DhtSocketPhase::QuerySend,
                                io_kind: DhtSocketErrorKind::from_io_error_kind(io_err.kind()),
                                raw_os_code: io_err.raw_os_error(),
                            },
                        ));
                    }
                }
            }

            let mut collected_peers = Vec::new();
            let mut received_valid_response = false;
            let mut responses_received: usize = 0;

            if !expected_tx_ids.is_empty() {
                let mut last_observed_monotonic_millis = start_monotonic_millis;
                let mut stationary_clock_polls: usize = 0;
                loop {
                    match socket.try_recv_from(&mut recv_buf) {
                        Ok((len, _peer_addr)) => {
                            match decode_krpc_response(
                                &recv_buf[..len],
                                max_datagram_bytes,
                                &expected_tx_ids,
                            ) {
                                Ok(KrpcResponseOutcome::Peers(mut peers)) => {
                                    received_valid_response = true;
                                    responses_received = responses_received.saturating_add(1);
                                    collected_peers.append(&mut peers);
                                    if responses_received >= expected_tx_ids.len() {
                                        break;
                                    }
                                }
                                Ok(KrpcResponseOutcome::RemoteError) => {
                                    saw_remote_krpc_error = true;
                                    responses_received = responses_received.saturating_add(1);
                                    if responses_received >= expected_tx_ids.len() {
                                        break;
                                    }
                                }
                                Err(reason) => {
                                    return Err(DhtDiscoveryError::from_krpc_protocol_refusal(
                                        DhtKrpcProtocolRefusalErrorParams {
                                            reason,
                                            datagram_byte_length: len,
                                        },
                                    ));
                                }
                            }
                        }
                        Err(io_err) if io_err.kind() == ErrorKind::WouldBlock => {
                            if received_valid_response {
                                break;
                            }
                            let now = self.enforce_deadline(
                                idempotency_key,
                                deadline_monotonic_millis,
                                attempts_completed,
                            )?;
                            if now > last_observed_monotonic_millis {
                                last_observed_monotonic_millis = now;
                                stationary_clock_polls = 0;
                            } else {
                                stationary_clock_polls = stationary_clock_polls.saturating_add(1);
                                if stationary_clock_polls >= MAX_NONBLOCKING_RECV_POLLS {
                                    break;
                                }
                            }
                            if stationary_clock_polls.is_multiple_of(OS_YIELD_POLL_STRIDE) {
                                std::thread::yield_now();
                            }
                            tokio::task::yield_now().await;
                        }
                        Err(io_err) if io_err.raw_os_error() == Some(WSAEMSGSIZE_RAW_OS_CODE) => {
                            return Err(DhtDiscoveryError::from_krpc_protocol_refusal(
                                DhtKrpcProtocolRefusalErrorParams {
                                    reason: DhtKrpcRefusalReason::OversizedDatagram,
                                    datagram_byte_length: max_datagram_bytes.saturating_add(1),
                                },
                            ));
                        }
                        Err(io_err) if is_retryable_socket_error(io_err.kind()) => {
                            saw_retryable_io_error = true;
                            break;
                        }
                        Err(io_err) => {
                            return Err(DhtDiscoveryError::from_udp_socket_io(
                                DhtUdpSocketIoErrorParams {
                                    phase: DhtSocketPhase::ResponseReceive,
                                    io_kind: DhtSocketErrorKind::from_io_error_kind(io_err.kind()),
                                    raw_os_code: io_err.raw_os_error(),
                                },
                            ));
                        }
                    }
                }
            }

            attempts_completed = attempts_completed.saturating_add(1);

            if received_valid_response {
                return Ok((collected_peers, attempts_completed));
            }

            if !saw_remote_krpc_error {
                saw_retryable_io_error = true;
            }

            if attempt_index < max_retries {
                self.enforce_deadline(
                    idempotency_key,
                    deadline_monotonic_millis,
                    attempts_completed,
                )?;
                if let Some(retry_bounds) = self.retry_bounds {
                    let completed_monotonic_millis = self
                        .await_retry_backoff(
                            idempotency_key,
                            retry_bounds,
                            u32::from(attempt_index),
                        )
                        .await?;
                    if completed_monotonic_millis >= deadline_monotonic_millis {
                        let deadline_millis = self.declaration.call_deadline_millis();
                        emit_deadline_elapsed(deadline_millis, attempts_completed);
                        return Err(DhtDiscoveryError::from_call_deadline_expired(
                            DhtCallDeadlineExpiredErrorParams {
                                deadline_millis,
                                attempts_completed,
                            },
                        ));
                    }
                }
            }
        }

        if saw_retryable_io_error {
            Err(DhtDiscoveryError::from_retry_budget_exhausted(
                DhtRetryBudgetExhaustedErrorParams {
                    max_retry_attempts: max_retries,
                    deadline_millis: self.declaration.call_deadline_millis(),
                },
            ))
        } else {
            Err(DhtDiscoveryError::from_bootstrap_unreachable(
                DhtBootstrapUnreachableErrorParams {
                    attempted_bootstrap_nodes: target_bootstraps.len(),
                    deadline_millis: self.declaration.call_deadline_millis(),
                },
            ))
        }
    }

    async fn invoke_inner(
        &self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortReturn {
        let query = match payload.envelope {
            DiscoveryInvocationEnvelope::ResumeByKey => {
                let err = dht_refusal(DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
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
                    self.declaration.member_declaration().clone(),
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

        let decoded_target = match decode_and_verify_query_locators(&query) {
            Ok(target) => target,
            Err(err) => {
                emit_outcome_refusal_err(&err);
                return Err(err);
            }
        };

        let expected_output_form = accepted
            .member_output_forms
            .get(&DiscoveryIdentifier::Dht)
            .copied()
            .unwrap_or(DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Dht,
                scheme_id: accepted.inherited_scheme_id,
                codec_kind: params.plan_params.output_codec_kind(),
            });
        let effective_limit = accepted
            .effective_member_candidate_limits
            .get(&DiscoveryIdentifier::Dht)
            .copied()
            .unwrap_or_else(|| {
                self.declaration
                    .member_declaration()
                    .max_candidates_per_query()
                    .min(params.plan_params.max_candidates_per_source())
            });

        let (observed_endpoints, attempts_completed) = match self
            .execute_krpc_lookup(payload.idempotency_key, decoded_target.info_hash)
            .await
        {
            Ok(result) => result,
            Err(dht_err) => {
                emit_outcome_dht_err(&dht_err);
                return Err(dht_err.into_discovery_error());
            }
        };

        if observed_endpoints.len() > effective_limit {
            emit_bound_reached(
                DhtDiscoverySettingField::MaxCandidatesPerQuery,
                effective_limit,
                observed_endpoints.len(),
            );
        }

        let candidate_form = expected_output_form.candidate_peer_form();
        let mut candidates = Vec::with_capacity(observed_endpoints.len().min(effective_limit));
        for endpoint in observed_endpoints.into_iter().take(effective_limit) {
            let product =
                match CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                    form: candidate_form,
                    view: CandidatePeerView {
                        source_id: DiscoverySourceId::Dht,
                        object_root: decoded_target.expected_object_root,
                        endpoint,
                    },
                }) {
                    Ok(product) => product,
                    Err(err) => {
                        let family_err = dht_refusal(DiscoveryRefusalDetail::SwarmLocators(err));
                        emit_outcome_refusal_err(&family_err);
                        return Err(family_err);
                    }
                };
            candidates.push(product);
        }

        let batch = match DiscoveryMemberCandidateBatch::try_new(
            DiscoveryMemberCandidateBatchConstructorParams {
                output_form: expected_output_form,
                candidates,
            },
        ) {
            Ok(batch) => batch,
            Err(err) => {
                let family_err = dht_refusal(DiscoveryRefusalDetail::Declaration(err));
                emit_outcome_refusal_err(&family_err);
                return Err(family_err);
            }
        };

        emit_outcome_ok(
            batch.candidates().len(),
            effective_limit,
            attempts_completed,
        );
        Ok(batch)
    }
}

impl IDiscoveryPort for DhtDiscoveryAdapter {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        let span = invocation_span(InvocationSpanFields {
            idempotency_scope: payload.idempotency_key.scope_kind(),
            udp_bind_scope: self.declaration.udp_bind_scope(),
            output_codec: params.plan_params.output_codec_kind(),
            admitted_peer_policy: params.plan_params.admitted_peer_policy(),
        });
        Box::pin(self.invoke_inner(params, payload).instrument(span))
    }
}
