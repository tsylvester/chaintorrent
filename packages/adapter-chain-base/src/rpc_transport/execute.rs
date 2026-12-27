//! Cancel-safe four-slot [`execute_base_json_rpc`] transport entrypoint over split [`clock_port::call`] and [`super::IBaseRpcWireExchange`].

use clock_port::call::{CallClockParams, CallClockPayload, read_clock, wait_clock_retry};
use clock_port::declaration::{
    ClockFreshnessVerdict, ClockOperationKind, ClockRequestForm, ClockRequestProduct,
    ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampView,
    EncodeClockRequestParams, RetryBackoffDelayParams,
};
use clock_port::port::ClockInvocationEnvelope;

use crate::error::{
    BaseChainErrorDetail, BaseHttpStatusCode, BaseRpcTransportReason, BaseTlsRefusalReason,
};
use crate::settings::BaseEndpointRole;

use super::interface::{
    BaseHttpRetryDisposition, BaseJsonRpcResponse, BaseRpcTransportDeps, BaseRpcTransportParams,
    BaseRpcTransportPayload, BaseRpcWireFault, BaseRpcWireRequestParams,
    DecodeJsonRpcResponseParams, ExecuteBaseJsonRpcFuture, ExecuteBaseJsonRpcReturn,
    MAX_RPC_RESPONSE_BYTES,
};
use super::policy_and_decode::{
    classify_http_status, classify_tls_negotiation, decode_json_rpc_response_bytes,
};

fn read_start_wall_clock(
    deps: &BaseRpcTransportDeps,
    params: &BaseRpcTransportParams,
    payload: &BaseRpcTransportPayload,
    endpoint_role: BaseEndpointRole,
) -> Result<u64, Box<BaseChainErrorDetail>> {
    let wall_request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    })
    .map_err(|_| {
        Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role,
            reason: BaseRpcTransportReason::CallDeadlineExpired,
            attempts_made: 0_u8,
            http_status_code: None,
            json_rpc_code: None,
        })
    })?;
    let timestamp = read_clock(
        &deps.clock_deps,
        CallClockParams {
            identifier: params.clock_identifier,
            plan_params: ClockStagePlanParams {
                required_authority_scope: params.clock_read_authority,
                requested_form: ClockRequestForm::WallClockSample,
            },
        },
        CallClockPayload {
            idempotency_key: payload.clock_invocation_template.idempotency_key,
            envelope: ClockInvocationEnvelope::Fresh(wall_request),
        },
    )
    .map_err(|source| {
        Box::new(BaseChainErrorDetail::Clock {
            operation: ClockOperationKind::WallClockSample,
            source,
        })
    })?;
    let decoded = timestamp
        .decode_receipt(ClockTimestampForm::WallClock)
        .map_err(|_| {
            Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason: BaseRpcTransportReason::CallDeadlineExpired,
                attempts_made: 0_u8,
                http_status_code: None,
                json_rpc_code: None,
            })
        })?;
    match decoded {
        ClockTimestampView::WallClock { unix_millis } => Ok(unix_millis),
        ClockTimestampView::Monotonic { .. }
        | ClockTimestampView::FreshnessEvaluated { .. }
        | ClockTimestampView::RetryWindowCompleted { .. } => {
            Err(Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason: BaseRpcTransportReason::CallDeadlineExpired,
                attempts_made: 0_u8,
                http_status_code: None,
                json_rpc_code: None,
            }))
        }
    }
}

fn check_call_freshness(
    deps: &BaseRpcTransportDeps,
    params: &BaseRpcTransportParams,
    payload: &BaseRpcTransportPayload,
    endpoint_role: BaseEndpointRole,
    start_wall_unix_millis: u64,
    attempts_made: u8,
) -> Result<u64, Box<BaseChainErrorDetail>> {
    let freshness_bounds = params.config.freshness_window_bounds();
    let request_form = ClockRequestForm::FreshnessWindowCheck(freshness_bounds);
    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: request_form,
        view: ClockRequestView::FreshnessWindowCheck {
            anchor_millis: start_wall_unix_millis,
            require_nonzero_unix_anchor: true,
        },
    })
    .map_err(|_| {
        Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role,
            reason: BaseRpcTransportReason::CallDeadlineExpired,
            attempts_made,
            http_status_code: None,
            json_rpc_code: None,
        })
    })?;
    let timestamp = read_clock(
        &deps.clock_deps,
        CallClockParams {
            identifier: params.clock_identifier,
            plan_params: ClockStagePlanParams {
                required_authority_scope: params.clock_read_authority,
                requested_form: request_form,
            },
        },
        CallClockPayload {
            idempotency_key: payload.clock_invocation_template.idempotency_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .map_err(|source| {
        Box::new(BaseChainErrorDetail::Clock {
            operation: ClockOperationKind::FreshnessWindowCheck,
            source,
        })
    })?;
    let decoded = timestamp
        .decode_receipt(ClockTimestampForm::FreshnessEvaluated(freshness_bounds))
        .map_err(|_| {
            Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason: BaseRpcTransportReason::CallDeadlineExpired,
                attempts_made,
                http_status_code: None,
                json_rpc_code: None,
            })
        })?;
    match decoded {
        ClockTimestampView::FreshnessEvaluated {
            evaluated_unix_millis,
            evaluation,
            ..
        } => match evaluation.verdict {
            ClockFreshnessVerdict::FreshWithinWindow => Ok(evaluated_unix_millis),
            ClockFreshnessVerdict::StalePastWindow
            | ClockFreshnessVerdict::ClockRegressionDetected => {
                Err(Box::new(BaseChainErrorDetail::RpcTransport {
                    endpoint_role,
                    reason: BaseRpcTransportReason::CallDeadlineExpired,
                    attempts_made,
                    http_status_code: None,
                    json_rpc_code: None,
                }))
            }
        },
        ClockTimestampView::WallClock { .. }
        | ClockTimestampView::Monotonic { .. }
        | ClockTimestampView::RetryWindowCompleted { .. } => {
            Err(Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason: BaseRpcTransportReason::CallDeadlineExpired,
                attempts_made,
                http_status_code: None,
                json_rpc_code: None,
            }))
        }
    }
}

async fn run_execute_base_json_rpc(
    deps: &BaseRpcTransportDeps,
    params: BaseRpcTransportParams,
    payload: BaseRpcTransportPayload,
) -> ExecuteBaseJsonRpcReturn {
    let endpoint_role = payload.request.endpoint_role();
    if params.max_response_bytes == 0_usize || params.max_response_bytes > MAX_RPC_RESPONSE_BYTES {
        return Err(Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role,
            reason: BaseRpcTransportReason::ResponsePayloadOversized,
            attempts_made: 0_u8,
            http_status_code: None,
            json_rpc_code: None,
        }));
    }

    let endpoint_url = params
        .config
        .resolve_endpoint(endpoint_role, params.endpoint_index)
        .map_err(|_| {
            Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason: BaseRpcTransportReason::ConnectionRefused,
                attempts_made: 0_u8,
                http_status_code: None,
                json_rpc_code: None,
            })
        })?
        .clone();

    let wire_body = payload.request.encode_wire_json_bytes().map_err(|_| {
        Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role,
            reason: BaseRpcTransportReason::JsonRpcProtocolError,
            attempts_made: 0_u8,
            http_status_code: None,
            json_rpc_code: None,
        })
    })?;

    let start_wall_unix_millis = read_start_wall_clock(deps, &params, &payload, endpoint_role)?;

    let retry_and_deadline = params.config.settings().retry_and_deadline();
    let max_retry_attempts = retry_and_deadline.max_retry_attempts();
    let call_deadline_millis = retry_and_deadline.call_deadline_millis();

    for attempt_index in 0_u8..=max_retry_attempts {
        let Some(attempts_made) = attempt_index.checked_add(1_u8) else {
            return Err(Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason: BaseRpcTransportReason::RetryBudgetExhausted,
                attempts_made: attempt_index,
                http_status_code: None,
                json_rpc_code: None,
            }));
        };
        if attempt_index >= 1_u8 {
            let _ = check_call_freshness(
                deps,
                &params,
                &payload,
                endpoint_role,
                start_wall_unix_millis,
                attempt_index,
            )?;
        }

        let wire_params = BaseRpcWireRequestParams {
            endpoint_role,
            endpoint_url: endpoint_url.clone(),
            tls_policy: params.config.tls_policy().clone(),
            call_deadline_millis,
            max_response_bytes: params.max_response_bytes,
        };

        let wire_outcome = deps
            .wire_exchange
            .send_json_rpc_post(wire_params, wire_body.clone())
            .await;

        let transient_failure: (BaseRpcTransportReason, Option<BaseHttpStatusCode>) =
            match wire_outcome {
                Err(BaseRpcWireFault::TlsRefused(verdict)) => {
                    classify_tls_negotiation(endpoint_role, verdict)?;
                    return Err(Box::new(BaseChainErrorDetail::TlsHandshake {
                        endpoint_role,
                        reason: BaseTlsRefusalReason::HandshakeProtocolViolation,
                    }));
                }
                Err(BaseRpcWireFault::ResponseOversized) => {
                    return Err(Box::new(BaseChainErrorDetail::RpcTransport {
                        endpoint_role,
                        reason: BaseRpcTransportReason::ResponsePayloadOversized,
                        attempts_made,
                        http_status_code: None,
                        json_rpc_code: None,
                    }));
                }
                Err(BaseRpcWireFault::ConnectionRefused) => {
                    (BaseRpcTransportReason::ConnectionRefused, None)
                }
                Err(BaseRpcWireFault::CallDeadlineExpired) => {
                    (BaseRpcTransportReason::CallDeadlineExpired, None)
                }
                Ok(wire_response) => {
                    classify_tls_negotiation(endpoint_role, wire_response.tls_verdict)?;
                    let (http_status, disposition) = classify_http_status(
                        endpoint_role,
                        wire_response.http_status_code,
                        attempts_made,
                    )?;
                    match disposition {
                        BaseHttpRetryDisposition::AcceptedSuccess => {
                            let result_json = decode_json_rpc_response_bytes(
                                DecodeJsonRpcResponseParams {
                                    endpoint_role,
                                    expected_request_id: payload.request.request_id(),
                                    max_response_bytes: params.max_response_bytes,
                                    attempts_made,
                                    http_status_code: Some(http_status),
                                },
                                &wire_response.body_bytes,
                            )?;
                            let observed_wall_clock_unix_millis = check_call_freshness(
                                deps,
                                &params,
                                &payload,
                                endpoint_role,
                                start_wall_unix_millis,
                                attempts_made,
                            )?;
                            return Ok(BaseJsonRpcResponse {
                                request_id: payload.request.request_id(),
                                result_json,
                                observed_wall_clock_unix_millis,
                                attempts_made,
                                endpoint_role,
                                endpoint_index: params.endpoint_index,
                            });
                        }
                        BaseHttpRetryDisposition::TerminalClientRejection => {
                            return Err(Box::new(BaseChainErrorDetail::RpcTransport {
                                endpoint_role,
                                reason: BaseRpcTransportReason::HttpStatusRejected,
                                attempts_made,
                                http_status_code: Some(http_status),
                                json_rpc_code: None,
                            }));
                        }
                        BaseHttpRetryDisposition::TransientRetryable => (
                            BaseRpcTransportReason::HttpStatusRejected,
                            Some(http_status),
                        ),
                    }
                }
            };

        let (transient_reason, transient_http_status) = transient_failure;
        if attempt_index == max_retry_attempts {
            let final_reason = if max_retry_attempts >= 1_u8 {
                BaseRpcTransportReason::RetryBudgetExhausted
            } else {
                transient_reason
            };
            return Err(Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason: final_reason,
                attempts_made,
                http_status_code: transient_http_status,
                json_rpc_code: None,
            }));
        }

        let Some(retry_bounds) = params.config.retry_backoff_bounds() else {
            return Err(Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason: BaseRpcTransportReason::RetryBudgetExhausted,
                attempts_made,
                http_status_code: transient_http_status,
                json_rpc_code: None,
            }));
        };
        let jitter_millis = payload
            .retry_jitter_millis_per_attempt
            .get(usize::from(attempt_index))
            .copied()
            .unwrap_or(0_u64)
            .min(retry_bounds.max_ceiling_millis());
        let computed_wait_millis = retry_bounds
            .compute_backoff_delay(RetryBackoffDelayParams {
                attempt_index: u32::from(attempt_index),
                jitter_millis,
            })
            .map_err(|_| {
                Box::new(BaseChainErrorDetail::RpcTransport {
                    endpoint_role,
                    reason: BaseRpcTransportReason::RetryBudgetExhausted,
                    attempts_made,
                    http_status_code: transient_http_status,
                    json_rpc_code: None,
                })
            })?;
        let wait_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
        let wait_request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: wait_form,
            view: ClockRequestView::RetryBackoffWait {
                attempt_index: u32::from(attempt_index),
                jitter_millis,
                computed_wait_millis,
            },
        })
        .map_err(|_| {
            Box::new(BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason: BaseRpcTransportReason::RetryBudgetExhausted,
                attempts_made,
                http_status_code: transient_http_status,
                json_rpc_code: None,
            })
        })?;
        let _ = wait_clock_retry(
            &deps.clock_deps,
            CallClockParams {
                identifier: params.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: params.clock_wait_authority,
                    requested_form: wait_form,
                },
            },
            CallClockPayload {
                idempotency_key: payload.clock_invocation_template.idempotency_key,
                envelope: ClockInvocationEnvelope::Fresh(wait_request),
            },
        )
        .await
        .map_err(|source| {
            Box::new(BaseChainErrorDetail::Clock {
                operation: ClockOperationKind::RetryBackoffWait,
                source,
            })
        })?;
    }

    let exhausted_attempts = max_retry_attempts
        .checked_add(1_u8)
        .unwrap_or(max_retry_attempts);
    Err(Box::new(BaseChainErrorDetail::RpcTransport {
        endpoint_role,
        reason: BaseRpcTransportReason::RetryBudgetExhausted,
        attempts_made: exhausted_attempts,
        http_status_code: None,
        json_rpc_code: None,
    }))
}

/// Primary cancel-safe four-slot Stage-1 `Base` JSON-RPC transport entrypoint (`XA-01@v2`, `XA-06@v3`, `XA-10@v3`, `XA-11@v2`).
pub fn execute_base_json_rpc<'a>(
    deps: &'a BaseRpcTransportDeps,
    params: BaseRpcTransportParams,
    payload: BaseRpcTransportPayload,
) -> ExecuteBaseJsonRpcFuture<'a> {
    Box::pin(run_execute_base_json_rpc(deps, params, payload))
}
