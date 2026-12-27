//! Async `IIpcPort::invoke` entry, cancel-safe RAII slot reservation, presence prompting, and bounded wire exchange for [`super::UnixSocketIpcAdapter`].

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use ipc_port::declaration::{
    IpcControlPrincipalProduct, IpcDeclarationError, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcPrincipalAuthMechanism, MAX_PRE_PARSE_FRAME_BYTES,
    PreParseFrameSizeCheckParams, SingleUsePresenceNonce,
};
use ipc_port::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};
use ipc_port::port::{
    IIpcPort, IpcCallFuture, IpcOutput, IpcPortParams, IpcPortPayload,
    IpcPresenceConfirmationOutcome,
};
use tokio::time::timeout;

use crate::declaration::UNIX_SOCKET_IPC_IDENTIFIER;
use crate::error::{
    UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams,
    UnixSocketOperation, UnixSocketOsFailureKind, UnixSocketResourceCeiling,
};

use super::interface::{
    DecodeUnixSocketWireFrameDeps, DecodeUnixSocketWireFrameParams, EncodeUnixSocketWireFrameDeps,
    EncodeUnixSocketWireFrameParams, EncodeUnixSocketWireFramePayload, UnixSocketIpcAdapter,
    UnixSocketPresencePromptRequest, UnixSocketPromptDecision, UnixSocketWireExchangeRequest,
};
use super::telemetry::{
    SpanFuture, adapter_operation_span, emit_invoke_success_event, emit_ipc_error_event,
    emit_setting_event, format_run_key,
};
use super::validate::{ValidatedAdapterRequest, value_refusal};
use super::wire::{decode_unix_socket_wire_frame, encode_unix_socket_wire_frame};

struct SlotReservationGuard<'a> {
    adapter: &'a UnixSocketIpcAdapter,
    active: bool,
}

impl<'a> SlotReservationGuard<'a> {
    fn new(adapter: &'a UnixSocketIpcAdapter) -> Self {
        Self {
            adapter,
            active: true,
        }
    }

    fn release(&mut self) {
        if self.active {
            self.active = false;
            if let Ok(mut guard) = self.adapter.state.lock() {
                guard.active_connections = guard.active_connections.saturating_sub(1);
                guard.inbound_queue_depth = guard.inbound_queue_depth.saturating_sub(1);
            }
        }
    }
}

impl Drop for SlotReservationGuard<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

fn attach_unconsumed(
    error: UnixSocketIpcError,
    caller_principal: IpcControlPrincipalProduct,
    presence_nonce: Option<SingleUsePresenceNonce>,
) -> IpcError {
    let parts = error.into_parts();
    UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
        cause: parts.cause,
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(caller_principal),
            presence_nonce,
        },
    })
    .into_ipc_error()
}

fn lock_closed_ipc_error(
    caller_principal: IpcControlPrincipalProduct,
    presence_nonce: Option<SingleUsePresenceNonce>,
) -> IpcError {
    UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
        cause: UnixSocketIpcErrorCause::OsTransport {
            operation: UnixSocketOperation::FrameExchange,
            failure_kind: UnixSocketOsFailureKind::TransportClosed,
            deadline_millis: None,
        },
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(caller_principal),
            presence_nonce,
        },
    })
    .into_ipc_error()
}

impl UnixSocketIpcAdapter {
    async fn invoke_inner(
        &self,
        params: IpcPortParams,
        payload: IpcPortPayload,
    ) -> Result<IpcOutput, IpcError> {
        if payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(value_refusal(
                IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroTimestamp),
                payload.input.caller_principal,
                payload.input.presence_nonce,
            ));
        }

        let encoded_len_u32 = match u32::try_from(payload.input.inbound_frame.encoded_byte_length())
        {
            Ok(len) => len,
            Err(_) => {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(
                        IpcDeclarationError::ArithmeticOverflow,
                    ),
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            }
        };
        if let Err(decl_err) = params.plan_params.frame_bound().check_pre_parse_frame_size(
            PreParseFrameSizeCheckParams {
                direction: IpcFrameDirection::Inbound,
                declared_frame_bytes: encoded_len_u32,
            },
        ) {
            let detail = if let IpcDeclarationError::FrameSizeExceedsPreParseBound {
                direction,
                actual_bytes,
                max_bound_bytes,
            } = decl_err
            {
                emit_setting_event("max_inbound_frame_bytes");
                IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
                    direction,
                    actual_bytes,
                    max_bound_bytes,
                }
            } else {
                IpcLiveRefusalDetail::BoundaryDeclaration(decl_err)
            };
            return Err(value_refusal(
                detail,
                payload.input.caller_principal,
                payload.input.presence_nonce,
            ));
        }

        let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_queue_depth,
            ..
        } = params.plan_params.frame_bound();
        let max_conns = self.settings.max_concurrent_connections();
        let mut slot_guard = {
            let mut guard = match self.state.lock() {
                Ok(g) => g,
                Err(_) => {
                    return Err(lock_closed_ipc_error(
                        payload.input.caller_principal,
                        payload.input.presence_nonce,
                    ));
                }
            };
            if guard.inbound_queue_depth >= max_inbound_queue_depth {
                drop(guard);
                emit_setting_event("max_inbound_queue_depth");
                return Err(value_refusal(
                    IpcLiveRefusalDetail::InboundQueueSaturated {
                        max_queue_depth: max_inbound_queue_depth,
                    },
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            }
            if guard.active_connections >= max_conns {
                drop(guard);
                emit_setting_event("max_concurrent_connections");
                return Err(
                    UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
                        cause: UnixSocketIpcErrorCause::ResourceCeilingReached {
                            ceiling_kind: UnixSocketResourceCeiling::ConcurrentConnections,
                            limit: max_conns,
                        },
                        unconsumed_inputs: IpcUnconsumedInputs {
                            control_principal: Some(payload.input.caller_principal),
                            presence_nonce: payload.input.presence_nonce,
                        },
                    })
                    .into_ipc_error(),
                );
            }
            let Some(next_queue) = guard.inbound_queue_depth.checked_add(1) else {
                drop(guard);
                return Err(value_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(
                        IpcDeclarationError::ArithmeticOverflow,
                    ),
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            };
            let Some(next_conns) = guard.active_connections.checked_add(1) else {
                drop(guard);
                return Err(value_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(
                        IpcDeclarationError::ArithmeticOverflow,
                    ),
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            };
            guard.inbound_queue_depth = next_queue;
            guard.active_connections = next_conns;
            drop(guard);
            SlotReservationGuard::new(self)
        };

        let validated = self.validate_and_decode_request(&params, payload)?;
        let result = self.execute_prompt_and_exchange(&params, validated).await;
        slot_guard.release();
        result
    }

    async fn execute_prompt_and_exchange(
        &self,
        params: &IpcPortParams,
        validated: ValidatedAdapterRequest,
    ) -> Result<IpcOutput, IpcError> {
        let deadline_millis = params.plan_params.request_deadline_millis();

        if let Some(ref info) = validated.nonce_info {
            let already_consumed = match self.state.lock() {
                Ok(guard) => guard.consumed_presence_nonce_digests.contains(&info.digest),
                Err(_) => {
                    return Err(lock_closed_ipc_error(
                        validated.caller_principal,
                        validated.presence_nonce,
                    ));
                }
            };
            if already_consumed {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
                    validated.caller_principal,
                    validated.presence_nonce,
                ));
            }

            let Some(ref prompt) = self.presence_prompt else {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::PresenceConfirmationRequired {
                        operation: validated.frame_view.operation,
                    },
                    validated.caller_principal,
                    validated.presence_nonce,
                ));
            };
            let prompt_req = UnixSocketPresencePromptRequest {
                operation: validated.frame_view.operation,
                correlation_id: validated.frame_view.correlation_id,
                principal: info.view.principal.clone(),
                confirmation_surface: info.view.allowed_surface,
                nonce_digest: info.digest,
                expires_at_unix_millis: info.view.expires_at_unix_millis,
            };
            match timeout(
                Duration::from_millis(deadline_millis),
                prompt.confirm_presence(prompt_req),
            )
            .await
            {
                Ok(Ok(UnixSocketPromptDecision::Approved)) => {}
                Ok(Ok(UnixSocketPromptDecision::Declined)) => {
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::PresenceConfirmationRejected {
                            operation: validated.frame_view.operation,
                            surface: info.view.allowed_surface,
                        },
                        validated.caller_principal,
                        validated.presence_nonce,
                    ));
                }
                Ok(Err(prompt_err)) => {
                    return Err(attach_unconsumed(
                        prompt_err,
                        validated.caller_principal,
                        validated.presence_nonce,
                    ));
                }
                Err(_) => {
                    emit_setting_event("request_deadline_millis");
                    return Err(IpcError::from_pre_effect_refusal(
                        PreEffectRefusalErrorParams {
                            disposition: IpcPreEffectDisposition::PreEffectFailure,
                            member_id: Some(UNIX_SOCKET_IPC_IDENTIFIER),
                            refusal_detail: IpcLiveRefusalDetail::DeadlineExceeded {
                                deadline_millis,
                            },
                            unconsumed_inputs: IpcUnconsumedInputs {
                                control_principal: Some(validated.caller_principal),
                                presence_nonce: validated.presence_nonce,
                            },
                        },
                    ));
                }
            }
        }

        let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes,
            max_outbound_frame_bytes,
            max_inbound_queue_depth,
        } = params.plan_params.frame_bound();
        let wire_frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: max_inbound_frame_bytes
                .saturating_add(16)
                .min(MAX_PRE_PARSE_FRAME_BYTES),
            max_outbound_frame_bytes: max_outbound_frame_bytes
                .saturating_add(16)
                .min(MAX_PRE_PARSE_FRAME_BYTES),
            max_inbound_queue_depth,
        };

        let outbound_wire_bytes = match encode_unix_socket_wire_frame(
            &EncodeUnixSocketWireFrameDeps {},
            EncodeUnixSocketWireFrameParams {
                frame_bound: wire_frame_bound,
            },
            EncodeUnixSocketWireFramePayload {
                view: validated.frame_view.clone(),
            },
        ) {
            Ok(bytes) => bytes,
            Err(wire_err) => {
                return Err(attach_unconsumed(
                    wire_err,
                    validated.caller_principal,
                    validated.presence_nonce,
                ));
            }
        };

        let exchange_req = UnixSocketWireExchangeRequest {
            endpoint_label: params.plan_params.endpoint_label().clone(),
            frame_bound: wire_frame_bound,
            control_auth_mechanism: validated.principal_view.auth_mechanism,
            outbound_wire_bytes,
        };
        let exchange_resp = match timeout(
            Duration::from_millis(deadline_millis),
            self.transport.exchange_frame(exchange_req),
        )
        .await
        {
            Ok(Ok(resp)) => resp,
            Ok(Err(transport_err)) => {
                return Err(attach_unconsumed(
                    transport_err,
                    validated.caller_principal,
                    validated.presence_nonce,
                ));
            }
            Err(_) => {
                emit_setting_event("request_deadline_millis");
                return Err(IpcError::from_pre_effect_refusal(
                    PreEffectRefusalErrorParams {
                        disposition: IpcPreEffectDisposition::PreEffectFailure,
                        member_id: Some(UNIX_SOCKET_IPC_IDENTIFIER),
                        refusal_detail: IpcLiveRefusalDetail::DeadlineExceeded { deadline_millis },
                        unconsumed_inputs: IpcUnconsumedInputs {
                            control_principal: Some(validated.caller_principal),
                            presence_nonce: validated.presence_nonce,
                        },
                    },
                ));
            }
        };

        if validated.principal_view.auth_mechanism == IpcPrincipalAuthMechanism::OsPeerCredentials
            && !exchange_resp.peer_verification.peer_credentials_verified
        {
            return Err(value_refusal(
                IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                    mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
                },
                validated.caller_principal,
                validated.presence_nonce,
            ));
        }

        let response_view = match decode_unix_socket_wire_frame(
            &DecodeUnixSocketWireFrameDeps {},
            DecodeUnixSocketWireFrameParams {
                direction: IpcFrameDirection::Outbound,
                frame_bound: wire_frame_bound,
            },
            &exchange_resp.response_wire_bytes,
        ) {
            Ok(view) => view,
            Err(wire_err) => {
                if let UnixSocketIpcErrorCause::PreParseFrameBoundExceeded { .. } = wire_err.cause()
                {
                    emit_setting_event("max_outbound_frame_bytes");
                }
                return Err(attach_unconsumed(
                    wire_err,
                    validated.caller_principal,
                    validated.presence_nonce,
                ));
            }
        };

        self.build_outbound_commit_and_finalize(params, validated, response_view.payload_body)
            .await
    }
}

impl IIpcPort for UnixSocketIpcAdapter {
    fn invoke<'a>(&'a self, params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
        let run_key = format_run_key(payload.idempotency_key.correlation_id());
        let endpoint_label = params.plan_params.endpoint_label().as_str().to_owned();
        let span = adapter_operation_span(
            &run_key,
            "ipc.invoke",
            UNIX_SOCKET_IPC_IDENTIFIER.name(),
            &endpoint_label,
        );
        let fut = Box::pin(async move {
            let result = self.invoke_inner(params, payload).await;
            match &result {
                Ok(output) => {
                    let presence_label = match output.presence_outcome {
                        IpcPresenceConfirmationOutcome::NotRequired => "not_required",
                        IpcPresenceConfirmationOutcome::Confirmed(_) => "confirmed",
                    };
                    emit_invoke_success_event(presence_label);
                }
                Err(error) => emit_ipc_error_event(error),
            }
            result
        });
        Box::pin(SpanFuture::new(span, fut))
    }
}
