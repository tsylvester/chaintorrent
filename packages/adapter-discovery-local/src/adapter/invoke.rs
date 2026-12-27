//! [`IDiscoveryPort`] implementation for [`LocalDiscoveryAdapter`] over non-blocking
//! `tokio::net::UdpSocket`, split `clock-port/call`, and secret-free direct `tracing` instrumentation.

use std::io::ErrorKind;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use discovery_port::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryAcceptedForms,
    DiscoveryQueryReceiptDescriptors, DiscoveryReceivedEnvelopeForms, accept_discovery,
};
use discovery_port::declaration::{
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchConstructorParams, DiscoveryMemberOutputForm,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};
use discovery_port::port::{DiscoveryPortCallFuture, DiscoveryPortParams, IDiscoveryPort};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerProduct, CandidatePeerProductConstructorParams,
    CandidatePeerView, DiscoverySourceId, SwarmLocatorForm,
};
use tracing::Instrument;

use crate::error::{
    CallDeadlineExpiredErrorParams, LocalDiscoveryError, LocalDiscoverySocketErrorKind,
    LocalDiscoverySocketPhase, MalformedPeerDatagramErrorParams, RetryBudgetExhaustedErrorParams,
    SocketIoErrorParams,
};

#[cfg(test)]
use super::interface::TestSocketFaultMode;
use super::interface::{LocalDiscoveryAdapter, MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES};
use super::invoke_accept::{decode_and_verify_query_root, map_composition_refusal};
use super::telemetry::{
    InvokeSpanParams, create_invoke_span, emit_candidate_bound_reached, emit_deadline_elapsed,
    emit_outcome_err, emit_outcome_ok,
};
use super::wire::{decode_peer_response_datagram, encode_query_datagram};

struct UdpDiscoveryExecution {
    batch: DiscoveryMemberCandidateBatch,
    attempts_completed: u8,
}

const fn is_retryable_io_kind(kind: LocalDiscoverySocketErrorKind) -> bool {
    match kind {
        LocalDiscoverySocketErrorKind::NetworkUnreachable
        | LocalDiscoverySocketErrorKind::TimedOut
        | LocalDiscoverySocketErrorKind::Interrupted
        | LocalDiscoverySocketErrorKind::OtherIo => true,
        LocalDiscoverySocketErrorKind::PermissionDenied
        | LocalDiscoverySocketErrorKind::AddressInUse
        | LocalDiscoverySocketErrorKind::AddressNotAvailable => false,
    }
}

impl LocalDiscoveryAdapter {
    #[cfg(test)]
    fn check_test_socket_fault(&self) -> Option<TestSocketFaultMode> {
        let mut guard = self
            .test_socket_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match *guard {
            Some(TestSocketFaultMode::SendIo {
                phase,
                io_kind,
                remaining_failures,
            }) => {
                if remaining_failures == 0 {
                    *guard = None;
                    None
                } else {
                    let next = remaining_failures.saturating_sub(1);
                    if next == 0 {
                        *guard = None;
                    } else {
                        *guard = Some(TestSocketFaultMode::SendIo {
                            phase,
                            io_kind,
                            remaining_failures: next,
                        });
                    }
                    Some(TestSocketFaultMode::SendIo {
                        phase,
                        io_kind,
                        remaining_failures,
                    })
                }
            }
            other => other,
        }
    }

    async fn execute_udp_discovery(
        &self,
        idempotency_key: StageIdempotencyKey,
        expected_object_root: MerkleRoot,
        expected_output_form: DiscoveryMemberOutputForm,
        effective_limit: usize,
    ) -> Result<UdpDiscoveryExecution, DiscoveryError> {
        let start_monotonic = self.sample_monotonic_millis(idempotency_key)?;
        let deadline_monotonic =
            start_monotonic.saturating_add(self.declaration.call_deadline_millis());

        let socket = tokio::net::UdpSocket::bind(self.socket_binding.bind_addr())
            .await
            .map_err(|io_err| {
                LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                    phase: LocalDiscoverySocketPhase::Bind,
                    io_kind: LocalDiscoverySocketErrorKind::from_io_error_kind(io_err.kind()),
                    raw_os_code: io_err.raw_os_error(),
                })
                .into_discovery_error()
            })?;

        if let std::net::SocketAddr::V4(target_v4) = self.socket_binding.target_addr() {
            if target_v4.ip().is_broadcast() {
                socket.set_broadcast(true).map_err(|io_err| {
                    LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                        phase: LocalDiscoverySocketPhase::Bind,
                        io_kind: LocalDiscoverySocketErrorKind::from_io_error_kind(io_err.kind()),
                        raw_os_code: io_err.raw_os_error(),
                    })
                    .into_discovery_error()
                })?;
            } else if target_v4.ip().is_multicast() {
                socket.set_multicast_ttl_v4(1).map_err(|io_err| {
                    LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                        phase: LocalDiscoverySocketPhase::MulticastJoin,
                        io_kind: LocalDiscoverySocketErrorKind::from_io_error_kind(io_err.kind()),
                        raw_os_code: io_err.raw_os_error(),
                    })
                    .into_discovery_error()
                })?;
            }
        }

        let query_datagram = encode_query_datagram(&expected_object_root);
        let max_retry_attempts = self.declaration.max_retry_attempts();
        let mut attempts_completed = 0_u8;

        loop {
            let now = self.sample_monotonic_millis(idempotency_key)?;
            if now >= deadline_monotonic {
                emit_deadline_elapsed(self.declaration.call_deadline_millis(), attempts_completed);
                return Err(LocalDiscoveryError::from_call_deadline_expired(
                    CallDeadlineExpiredErrorParams {
                        deadline_millis: self.declaration.call_deadline_millis(),
                        attempts_completed,
                    },
                )
                .into_discovery_error());
            }

            #[cfg(test)]
            if let Some(fault) = self.check_test_socket_fault() {
                match fault {
                    TestSocketFaultMode::CallDeadlineExpired => {
                        emit_deadline_elapsed(
                            self.declaration.call_deadline_millis(),
                            attempts_completed,
                        );
                        return Err(LocalDiscoveryError::from_call_deadline_expired(
                            CallDeadlineExpiredErrorParams {
                                deadline_millis: self.declaration.call_deadline_millis(),
                                attempts_completed,
                            },
                        )
                        .into_discovery_error());
                    }
                    TestSocketFaultMode::MalformedDatagram {
                        datagram_byte_length,
                    } => {
                        return Err(LocalDiscoveryError::from_malformed_peer_datagram(
                            MalformedPeerDatagramErrorParams {
                                datagram_byte_length,
                            },
                        )
                        .into_discovery_error());
                    }
                    TestSocketFaultMode::SendIo { phase, io_kind, .. } => {
                        if !is_retryable_io_kind(io_kind) {
                            return Err(LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                                phase,
                                io_kind,
                                raw_os_code: None,
                            })
                            .into_discovery_error());
                        }
                        if attempts_completed >= max_retry_attempts {
                            return Err(LocalDiscoveryError::from_retry_budget_exhausted(
                                RetryBudgetExhaustedErrorParams {
                                    max_retry_attempts,
                                    deadline_millis: self.declaration.call_deadline_millis(),
                                },
                            )
                            .into_discovery_error());
                        }
                        if let Some(bounds) = self.retry_bounds {
                            self.await_retry_backoff(idempotency_key, bounds, attempts_completed)
                                .await?;
                        }
                        attempts_completed = attempts_completed.saturating_add(1);
                        continue;
                    }
                }
            }

            match socket
                .send_to(&query_datagram, self.socket_binding.target_addr())
                .await
            {
                Ok(_) => {
                    attempts_completed = attempts_completed.saturating_add(1);
                    break;
                }
                Err(io_err) => {
                    let io_kind = LocalDiscoverySocketErrorKind::from_io_error_kind(io_err.kind());
                    if !is_retryable_io_kind(io_kind) {
                        return Err(LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                            phase: LocalDiscoverySocketPhase::BroadcastSend,
                            io_kind,
                            raw_os_code: io_err.raw_os_error(),
                        })
                        .into_discovery_error());
                    }
                    if attempts_completed >= max_retry_attempts {
                        return Err(LocalDiscoveryError::from_retry_budget_exhausted(
                            RetryBudgetExhaustedErrorParams {
                                max_retry_attempts,
                                deadline_millis: self.declaration.call_deadline_millis(),
                            },
                        )
                        .into_discovery_error());
                    }
                    if let Some(bounds) = self.retry_bounds {
                        self.await_retry_backoff(idempotency_key, bounds, attempts_completed)
                            .await?;
                    }
                    attempts_completed = attempts_completed.saturating_add(1);
                }
            }
        }

        let mut endpoints: Vec<CandidatePeerEndpoint> = Vec::new();
        let mut truncated = false;
        let mut received_matching_response = false;
        let mut buf = [0_u8; MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES];

        while !received_matching_response {
            let now = self.sample_monotonic_millis(idempotency_key)?;
            if now >= deadline_monotonic {
                emit_deadline_elapsed(self.declaration.call_deadline_millis(), attempts_completed);
                return Err(LocalDiscoveryError::from_call_deadline_expired(
                    CallDeadlineExpiredErrorParams {
                        deadline_millis: self.declaration.call_deadline_millis(),
                        attempts_completed,
                    },
                )
                .into_discovery_error());
            }

            if let Err(io_err) = socket.readable().await {
                let io_kind = LocalDiscoverySocketErrorKind::from_io_error_kind(io_err.kind());
                return Err(LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                    phase: LocalDiscoverySocketPhase::DatagramReceive,
                    io_kind,
                    raw_os_code: io_err.raw_os_error(),
                })
                .into_discovery_error());
            }

            let mut connection_reset = false;
            loop {
                match socket.try_recv_from(&mut buf) {
                    Ok((len, _peer)) => {
                        let slice = buf.get(0..len).unwrap_or(&[]);
                        let decoded = decode_peer_response_datagram(slice).map_err(|bad_len| {
                            LocalDiscoveryError::from_malformed_peer_datagram(
                                MalformedPeerDatagramErrorParams {
                                    datagram_byte_length: bad_len,
                                },
                            )
                            .into_discovery_error()
                        })?;
                        if decoded.object_root == expected_object_root {
                            received_matching_response = true;
                            for endpoint in decoded.endpoints {
                                if endpoints.len() >= effective_limit {
                                    truncated = true;
                                    break;
                                }
                                endpoints.push(endpoint);
                            }
                        }
                        if endpoints.len() >= effective_limit {
                            break;
                        }
                    }
                    Err(io_err) if io_err.kind() == ErrorKind::WouldBlock => break,
                    Err(io_err) if io_err.kind() == ErrorKind::ConnectionReset => {
                        // Unconnected UDP ICMP Port Unreachable on Windows indicates empty LAN.
                        connection_reset = true;
                        break;
                    }
                    Err(io_err) => {
                        let io_kind =
                            LocalDiscoverySocketErrorKind::from_io_error_kind(io_err.kind());
                        return Err(LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                            phase: LocalDiscoverySocketPhase::DatagramReceive,
                            io_kind,
                            raw_os_code: io_err.raw_os_error(),
                        })
                        .into_discovery_error());
                    }
                }
            }

            if connection_reset {
                break;
            }
        }

        if truncated {
            emit_candidate_bound_reached(
                self.declaration
                    .member_declaration()
                    .max_candidates_per_query(),
                effective_limit,
            );
        }

        let candidate_form = expected_output_form.candidate_peer_form();
        let mut candidates = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            let product = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                form: candidate_form,
                view: CandidatePeerView {
                    source_id: DiscoverySourceId::Local,
                    object_root: expected_object_root,
                    endpoint,
                },
            })
            .map_err(|err| {
                DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(DiscoveryIdentifier::Local),
                    detail: DiscoveryRefusalDetail::SwarmLocators(err),
                })
            })?;
            candidates.push(product);
        }

        let batch = DiscoveryMemberCandidateBatch::try_new(
            DiscoveryMemberCandidateBatchConstructorParams {
                output_form: expected_output_form,
                candidates,
            },
        )
        .map_err(|decl_err| {
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Local),
                detail: DiscoveryRefusalDetail::Declaration(decl_err),
            })
        })?;

        Ok(UdpDiscoveryExecution {
            batch,
            attempts_completed,
        })
    }

    async fn invoke_inner(
        &self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> Result<DiscoveryMemberCandidateBatch, DiscoveryError> {
        let query = match payload.envelope {
            DiscoveryInvocationEnvelope::ResumeByKey => {
                let err = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(DiscoveryIdentifier::Local),
                    detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                        idempotency_key: payload.idempotency_key,
                        effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                    },
                });
                emit_outcome_err(&err);
                return Err(err);
            }
            DiscoveryInvocationEnvelope::Fresh(query) => query,
        };

        let received_locator_forms: Vec<SwarmLocatorForm> =
            query.locators().iter().map(|loc| loc.form()).collect();
        let accepted: DiscoveryAcceptedForms = match accept_discovery(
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
            Ok(forms) => forms,
            Err(refusal) => {
                let err =
                    map_composition_refusal(refusal, query.query_form(), payload.idempotency_key);
                emit_outcome_err(&err);
                return Err(err);
            }
        };

        let expected_object_root = match decode_and_verify_query_root(&query) {
            Ok(root) => root,
            Err(err) => {
                emit_outcome_err(&err);
                return Err(err);
            }
        };

        let expected_output_form = match accepted
            .member_output_forms
            .get(&DiscoveryIdentifier::Local)
        {
            Some(&form) => form,
            None => {
                let err = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(DiscoveryIdentifier::Local),
                    detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                        identifier: DiscoveryIdentifier::Local,
                    },
                });
                emit_outcome_err(&err);
                return Err(err);
            }
        };

        let effective_limit = accepted
            .effective_member_candidate_limits
            .get(&DiscoveryIdentifier::Local)
            .copied()
            .unwrap_or_else(|| {
                self.declaration
                    .member_declaration()
                    .max_candidates_per_query()
                    .min(params.plan_params.max_candidates_per_source())
            });

        match self
            .execute_udp_discovery(
                payload.idempotency_key,
                expected_object_root,
                expected_output_form,
                effective_limit,
            )
            .await
        {
            Ok(execution) => {
                emit_outcome_ok(
                    execution.batch.candidates().len(),
                    effective_limit,
                    execution.attempts_completed,
                );
                Ok(execution.batch)
            }
            Err(err) => {
                emit_outcome_err(&err);
                Err(err)
            }
        }
    }
}

impl IDiscoveryPort for LocalDiscoveryAdapter {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        let span = create_invoke_span(InvokeSpanParams {
            idempotency_scope: payload.idempotency_key.scope_kind(),
            interface_scope: self.declaration.interface_scope(),
            output_codec: params.plan_params.output_codec_kind(),
            admitted_peer_policy: params.plan_params.admitted_peer_policy(),
        });
        Box::pin(self.invoke_inner(params, payload).instrument(span))
    }
}
