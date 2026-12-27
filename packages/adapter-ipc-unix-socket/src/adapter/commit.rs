//! Outbound product pre-validation, synchronous `Mutex` custody commit, and post-custody `finalize_exchange` for [`super::UnixSocketIpcAdapter`].

use std::time::Duration;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use ipc_port::declaration::{
    IpcControlPrincipalProduct, IpcDeclarationError, IpcFrameDirection,
    IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView,
    IpcPresenceReceiptConstructorParams, IpcPresenceReceiptProduct, IpcPresenceReceiptView,
    IpcSlotIdentifier, PreParseFrameSizeCheckParams, SingleUsePresenceNonce,
};
use ipc_port::error::{
    IpcError, IpcLiveRefusalDetail, IpcPostCustodyDisposition, IpcUnconsumedInputs,
    PostCustodyMemberSourceErrorParams,
};
use ipc_port::port::{
    IpcConfirmedPresenceOutput, IpcOutput, IpcPortAuthorityBinding, IpcPortParams,
    IpcPresenceConfirmationOutcome,
};
use tokio::time::timeout;

use crate::declaration::UNIX_SOCKET_IPC_IDENTIFIER;
use crate::error::{
    UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams,
    UnixSocketOperation, UnixSocketOsFailureKind,
};

use super::interface::{
    MAX_UNIX_SOCKET_CONSENT_TRACE_RECORDS, UnixSocketConsentTraceRecord,
    UnixSocketExchangeFinalizeRequest, UnixSocketIpcAdapter,
};
use super::telemetry::emit_setting_event;
use super::validate::{ValidatedAdapterRequest, value_refusal};

fn map_outbound_decl_error(decl_err: IpcDeclarationError) -> IpcLiveRefusalDetail {
    if let IpcDeclarationError::FrameSizeExceedsPreParseBound {
        direction,
        actual_bytes,
        max_bound_bytes,
    } = decl_err
    {
        IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
            direction,
            actual_bytes,
            max_bound_bytes,
        }
    } else {
        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err)
    }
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
    pub(super) async fn build_outbound_commit_and_finalize(
        &self,
        params: &IpcPortParams,
        validated: ValidatedAdapterRequest,
        response_payload_body: Vec<u8>,
    ) -> Result<IpcOutput, IpcError> {
        let ValidatedAdapterRequest {
            observed_at_unix_millis,
            caller_principal,
            presence_nonce,
            frame_view,
            principal_view,
            accepted_forms,
            nonce_info,
        } = validated;
        let deadline_millis = params.plan_params.request_deadline_millis();

        let outbound_form = accepted_forms.emitted_outbound_frame_form;
        if !params.emitted_outbound_frame_forms.contains(&outbound_form) {
            return Err(value_refusal(
                IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IpcSlotIdentifier::OutboundFrame,
                },
                caller_principal,
                presence_nonce,
            ));
        }
        let outbound_frame =
            match IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
                form_descriptor: outbound_form,
                view: IpcFrameEnvelopeView {
                    direction: IpcFrameDirection::Outbound,
                    operation: frame_view.operation,
                    correlation_id: frame_view.correlation_id,
                    idempotency_key: frame_view.idempotency_key,
                    payload_body: response_payload_body,
                },
            }) {
                Ok(frame) => frame,
                Err(decl_err) => {
                    return Err(value_refusal(
                        map_outbound_decl_error(decl_err),
                        caller_principal,
                        presence_nonce,
                    ));
                }
            };
        let outbound_len_u32 = match u32::try_from(outbound_frame.encoded_byte_length()) {
            Ok(len) => len,
            Err(_) => {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(
                        IpcDeclarationError::ArithmeticOverflow,
                    ),
                    caller_principal,
                    presence_nonce,
                ));
            }
        };
        if let Err(decl_err) = params.plan_params.frame_bound().check_pre_parse_frame_size(
            PreParseFrameSizeCheckParams {
                direction: IpcFrameDirection::Outbound,
                declared_frame_bytes: outbound_len_u32,
            },
        ) {
            if let IpcDeclarationError::FrameSizeExceedsPreParseBound { .. } = decl_err {
                emit_setting_event("max_outbound_frame_bytes");
            }
            return Err(value_refusal(
                map_outbound_decl_error(decl_err),
                caller_principal,
                presence_nonce,
            ));
        }

        let prepared_receipt = if let Some(ref info) = nonce_info {
            let IpcPortAuthorityBinding::ControlPrincipalWithPresence(ref escalation) =
                params.authority_binding
            else {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IpcSlotIdentifier::PresenceReceipt,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            };
            let Some(receipt_form) = accepted_forms.accepted_presence_receipt_form else {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IpcSlotIdentifier::PresenceReceipt,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            };
            if !escalation
                .emitted_presence_receipt_forms
                .contains(&receipt_form)
            {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IpcSlotIdentifier::PresenceReceipt,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
            match IpcPresenceReceiptProduct::try_new(IpcPresenceReceiptConstructorParams {
                form_descriptor: receipt_form,
                view: IpcPresenceReceiptView {
                    operation: frame_view.operation,
                    correlation_id: frame_view.correlation_id,
                    principal: escalation.control_binding.installing_principal.clone(),
                    confirmation_surface: info.view.allowed_surface,
                    nonce_digest: info.digest,
                    confirmed_at_unix_millis: observed_at_unix_millis,
                    consent_trace_recorded: true,
                },
            }) {
                Ok(receipt) => Some((
                    receipt,
                    escalation.control_binding.installing_principal.clone(),
                )),
                Err(decl_err) => {
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_principal,
                        presence_nonce,
                    ));
                }
            }
        } else {
            None
        };

        let (presence_outcome, presence_committed) = {
            let mut guard = match self.state.lock() {
                Ok(g) => g,
                Err(_) => return Err(lock_closed_ipc_error(caller_principal, presence_nonce)),
            };
            let Some(next_call_count) = guard.completed_call_count.checked_add(1_u64) else {
                drop(guard);
                return Err(value_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(
                        IpcDeclarationError::ArithmeticOverflow,
                    ),
                    caller_principal,
                    presence_nonce,
                ));
            };

            if let (Some(info), Some(nonce), Some((presence_receipt, installing_principal))) =
                (nonce_info, presence_nonce, prepared_receipt)
            {
                if guard.consumed_presence_nonce_digests.contains(&info.digest) {
                    drop(guard);
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
                        caller_principal,
                        Some(nonce),
                    ));
                }
                let commit_outcome = match nonce.commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                }) {
                    Ok(outcome) => outcome,
                    Err(commit_err) => {
                        let reason = commit_err.reason().clone();
                        let recovered_nonce = commit_err.into_unconsumed();
                        drop(guard);
                        return Err(value_refusal(
                            IpcLiveRefusalDetail::BoundaryDeclaration(reason),
                            caller_principal,
                            Some(recovered_nonce),
                        ));
                    }
                };
                let _ = guard.pending_presence_nonces.remove(&info.digest);
                let _ = guard.consumed_presence_nonce_digests.insert(info.digest);
                if guard.recorded_consent_traces.len() < MAX_UNIX_SOCKET_CONSENT_TRACE_RECORDS {
                    guard
                        .recorded_consent_traces
                        .push(UnixSocketConsentTraceRecord {
                            operation: frame_view.operation,
                            correlation_id: frame_view.correlation_id,
                            principal: installing_principal,
                            confirmation_surface: Some(info.view.allowed_surface),
                            nonce_digest: Some(info.digest),
                            recorded_at_unix_millis: observed_at_unix_millis,
                            confirmed: true,
                        });
                }
                guard.completed_call_count = next_call_count;
                drop(guard);
                drop(caller_principal);
                (
                    IpcPresenceConfirmationOutcome::Confirmed(IpcConfirmedPresenceOutput {
                        presence_receipt,
                        commit_receipt: commit_outcome.commit_receipt,
                    }),
                    true,
                )
            } else {
                if frame_view.operation.requires_consent_trace_record()
                    && let Some(principal) = principal_view.principal
                    && guard.recorded_consent_traces.len() < MAX_UNIX_SOCKET_CONSENT_TRACE_RECORDS
                {
                    guard
                        .recorded_consent_traces
                        .push(UnixSocketConsentTraceRecord {
                            operation: frame_view.operation,
                            correlation_id: frame_view.correlation_id,
                            principal,
                            confirmation_surface: None,
                            nonce_digest: None,
                            recorded_at_unix_millis: observed_at_unix_millis,
                            confirmed: true,
                        });
                }
                guard.completed_call_count = next_call_count;
                drop(guard);
                drop(caller_principal);
                (IpcPresenceConfirmationOutcome::NotRequired, false)
            }
        };

        let finalize_req = UnixSocketExchangeFinalizeRequest {
            endpoint_label: params.plan_params.endpoint_label().clone(),
            correlation_id: frame_view.correlation_id,
            presence_committed,
        };
        match timeout(
            Duration::from_millis(deadline_millis),
            self.transport.finalize_exchange(finalize_req),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(transport_err)) => {
                return Err(IpcError::from_post_custody_member_source(
                    PostCustodyMemberSourceErrorParams {
                        disposition: IpcPostCustodyDisposition::SettledPostEffect,
                        member_id: UNIX_SOCKET_IPC_IDENTIFIER,
                        source: Box::new(transport_err),
                    },
                ));
            }
            Err(_) => {
                emit_setting_event("request_deadline_millis");
                let timeout_err = UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
                    cause: UnixSocketIpcErrorCause::OsTransport {
                        operation: UnixSocketOperation::FrameExchange,
                        failure_kind: UnixSocketOsFailureKind::CallDeadlineExceeded,
                        deadline_millis: Some(deadline_millis),
                    },
                    unconsumed_inputs: IpcUnconsumedInputs::empty(),
                });
                return Err(IpcError::from_post_custody_member_source(
                    PostCustodyMemberSourceErrorParams {
                        disposition: IpcPostCustodyDisposition::SettledPostEffect,
                        member_id: UNIX_SOCKET_IPC_IDENTIFIER,
                        source: Box::new(timeout_err),
                    },
                ));
            }
        }

        Ok(IpcOutput {
            outbound_frame,
            presence_outcome,
        })
    }
}
