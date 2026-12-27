//! [`IIpcPort`] implementation for [`super::NamedPipeIpcAdapter`], enforcing direct secret-free `tracing` spans and structured events, bounded outbound wire-frame round-trip, synchronous mutex custody, and `XA-02@v2` single-use presence commit.

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
#[cfg(any(test, feature = "test-support"))]
use ipc_port::declaration::IpcFrameBoundFormDescriptor;
use ipc_port::declaration::{
    IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES, IpcDeclarationError, IpcFrameDirection,
    IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView,
    IpcIdentifier, IpcSlotIdentifier, PreParseFrameSizeCheckParams,
};
use ipc_port::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
use ipc_port::error::{IpcPostCustodyDisposition, PostCustodyMemberSourceErrorParams};
use ipc_port::port::{
    IIpcPort, IpcCallFuture, IpcConfirmedPresenceOutput, IpcOutput, IpcPortParams, IpcPortPayload,
    IpcPortReturn, IpcPresenceConfirmationOutcome,
};

use crate::error::{
    NamedPipeIpcError, NamedPipeIpcErrorCause, NamedPipeIpcErrorConstructorParams,
    NamedPipeOperationKind, NamedPipeWin32IoErrorParams,
};

use super::adapter_forms::{PreparedPresenceReceipt, prepare_presence_receipt};
use super::adapter_validate::ValidatedInvokeRequest;
use super::interface::{
    DecodeNamedPipeWireFrameDeps, DecodeNamedPipeWireFrameParams, EncodeNamedPipeWireFrameDeps,
    EncodeNamedPipeWireFrameParams, NAMED_PIPE_ADAPTER_TRACING_TARGET, NamedPipeConsentTraceMode,
    NamedPipeConsentTraceRecord, NamedPipeIpcAdapter, NamedPipeWireFrame,
    NamedPipeWireFrameConstructorParams, SETTING_MAX_OUTBOUND_FRAME_BYTES,
    SETTING_REQUEST_DEADLINE_MILLIS,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface::{NamedPipeContractScenario, SETTING_MAX_INBOUND_QUEUE_DEPTH};
use super::wire::{decode_untrusted_named_pipe_wire_frame, encode_named_pipe_wire_frame};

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

fn emit_pipe_error_event(pipe_err: &NamedPipeIpcError) {
    let threat = pipe_err.countered_threat().map(|t| t.name());
    tracing::error!(
        target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
        outcome = "error",
        disposition = pipe_err.pre_effect_disposition().name(),
        kind = pipe_err.kind().name(),
        failed_capability = pipe_err.failed_capability().name(),
        recovery_action = pipe_err.recovery_action().name(),
        countered_threat = threat,
        "named-pipe adapter error"
    );
}

fn encode_idempotency_key_block(
    key: Option<boundary_wrappers::idempotency_primitives::StageIdempotencyKey>,
) -> Option<Vec<u8>> {
    key.map(|k| {
        let mut block = Vec::with_capacity(IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES);
        block.push(k.scope_kind().tag());
        block.extend_from_slice(k.correlation_id());
        block.extend_from_slice(k.stage_identity_digest());
        block.extend_from_slice(&k.issued_at_unix_millis().to_le_bytes());
        block
    })
}

fn pre_effect_pipe_cause_error(
    cause: NamedPipeIpcErrorCause,
    caller_principal: ipc_port::declaration::IpcControlPrincipalProduct,
    presence_nonce: Option<ipc_port::declaration::SingleUsePresenceNonce>,
) -> IpcError {
    let pipe_err = NamedPipeIpcError::new(NamedPipeIpcErrorConstructorParams {
        cause,
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(caller_principal),
            presence_nonce,
        },
    });
    emit_pipe_error_event(&pipe_err);
    pipe_err.into_ipc_error()
}

#[cfg(any(test, feature = "test-support"))]
fn post_custody_transport_fault_error() -> IpcError {
    let pipe_err = NamedPipeIpcError::win32_pipe_io(NamedPipeWin32IoErrorParams {
        operation: NamedPipeOperationKind::WriteFrame,
        win32_error_code: Some(232_u32),
        unconsumed_inputs: IpcUnconsumedInputs::empty(),
    });
    emit_pipe_error_event(&pipe_err);
    IpcError::from_post_custody_member_source(PostCustodyMemberSourceErrorParams {
        disposition: IpcPostCustodyDisposition::SettledPostEffect,
        member_id: IpcIdentifier::NamedPipe,
        source: Box::new(pipe_err),
    })
}

impl NamedPipeIpcAdapter {
    fn execute_invoke(&self, params: IpcPortParams, payload: IpcPortPayload) -> IpcPortReturn {
        let span = tracing::info_span!(
            target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
            "invoke",
            member_id = self.declaration.member_id().name(),
            endpoint_label = self.settings.endpoint_label().as_str(),
            plan_max_tier = params.plan_params.max_caller_authority_tier().name(),
            deadline_millis = params.plan_params.request_deadline_millis(),
        );
        let _entered = span.enter();

        // 1. Refuse zero/uninitialized observation timestamps fail-closed before transport or parsing.
        if payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(self.value_refusal(
                IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroTimestamp),
                payload.input.caller_principal,
                payload.input.presence_nonce,
            ));
        }

        // 2. Outer-edge intake, bound, deadline, and Win32 security scenarios evaluated ahead of parsing.
        #[cfg(any(test, feature = "test-support"))]
        match self.contract_scenario {
            NamedPipeContractScenario::PreEffectTransportFault => {
                return Err(pre_effect_pipe_cause_error(
                    NamedPipeIpcErrorCause::Win32PipeIo {
                        operation: NamedPipeOperationKind::ConnectClient,
                        win32_error_code: Some(231_u32),
                    },
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            }
            NamedPipeContractScenario::RemoteClientRejected => {
                return Err(pre_effect_pipe_cause_error(
                    NamedPipeIpcErrorCause::RemoteClientRejected {
                        operation: NamedPipeOperationKind::VerifyClientAcl,
                        win32_error_code: Some(5_u32),
                    },
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            }
            NamedPipeContractScenario::FirstInstanceSquattingDetected => {
                return Err(pre_effect_pipe_cause_error(
                    NamedPipeIpcErrorCause::FirstInstanceSquattingDetected {
                        win32_error_code: Some(5_u32),
                    },
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            }
            NamedPipeContractScenario::TokenFileAccessViolation => {
                return Err(pre_effect_pipe_cause_error(
                    NamedPipeIpcErrorCause::TokenFileAccessOrPermissionViolation {
                        win32_error_code: Some(5_u32),
                    },
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            }
            NamedPipeContractScenario::InboundQueueSaturated => {
                let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                    max_inbound_queue_depth,
                    ..
                } = params.plan_params.frame_bound();
                tracing::warn!(
                    target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                    setting = SETTING_MAX_INBOUND_QUEUE_DEPTH,
                    max_inbound_queue_depth,
                    "inbound queue depth ceiling reached"
                );
                return Err(self.value_refusal(
                    IpcLiveRefusalDetail::InboundQueueSaturated {
                        max_queue_depth: max_inbound_queue_depth,
                    },
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            }
            NamedPipeContractScenario::DeadlineExceeded => {
                let deadline_millis = params.plan_params.request_deadline_millis();
                tracing::warn!(
                    target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                    setting = SETTING_REQUEST_DEADLINE_MILLIS,
                    deadline_millis,
                    outcome = "refused",
                    disposition = "pre_effect_failure",
                    "per-call request deadline elapsed"
                );
                return Err(IpcError::from_pre_effect_refusal(
                    PreEffectRefusalErrorParams {
                        disposition: IpcPreEffectDisposition::PreEffectFailure,
                        member_id: Some(IpcIdentifier::NamedPipe),
                        refusal_detail: IpcLiveRefusalDetail::DeadlineExceeded { deadline_millis },
                        unconsumed_inputs: IpcUnconsumedInputs {
                            control_principal: Some(payload.input.caller_principal),
                            presence_nonce: payload.input.presence_nonce,
                        },
                    },
                ));
            }
            NamedPipeContractScenario::Normal
            | NamedPipeContractScenario::PeerCredentialsRejected
            | NamedPipeContractScenario::PresencePromptRejected
            | NamedPipeContractScenario::PostCustodyTransportFault => {}
        }

        // 3. Validate bounds, forms, receipts, allowlist, authority, principal auth, fingerprints, and presence bindings.
        let validated = self.validate_and_decode_request(&params, payload)?;
        self.build_outbound_and_commit(&params, validated)
    }

    fn build_outbound_and_commit(
        &self,
        params: &IpcPortParams,
        validated: ValidatedInvokeRequest,
    ) -> IpcPortReturn {
        let ValidatedInvokeRequest {
            observed_at_unix_millis,
            caller_principal,
            presence_nonce,
            frame_view,
            principal_view,
            accepted_forms,
            nonce_info,
        } = validated;

        // 4. Pre-construct and bounds-check outbound frame and optional presence receipt strictly prior to commit.
        let outbound_form = accepted_forms.emitted_outbound_frame_form;
        if !params.emitted_outbound_frame_forms.contains(&outbound_form) {
            return Err(self.value_refusal(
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
                    payload_body: self.response_payload_body.clone(),
                },
            }) {
                Ok(frame) => frame,
                Err(decl_err) => {
                    return Err(self.value_refusal(
                        map_outbound_decl_error(decl_err),
                        caller_principal,
                        presence_nonce,
                    ));
                }
            };
        let outbound_len_u32 = match u32::try_from(outbound_frame.encoded_byte_length()) {
            Ok(len) => len,
            Err(_) => {
                return Err(self.value_refusal(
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
            tracing::warn!(
                target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                setting = SETTING_MAX_OUTBOUND_FRAME_BYTES,
                actual_bytes = outbound_len_u32,
                "outbound frame bound exceeded"
            );
            return Err(self.value_refusal(
                map_outbound_decl_error(decl_err),
                caller_principal,
                presence_nonce,
            ));
        }

        // Canonical canonical-codec wire-frame round-trip verification ahead of commit.
        let wire_frame = match NamedPipeWireFrame::try_new(NamedPipeWireFrameConstructorParams {
            direction: IpcFrameDirection::Outbound,
            authority_tier: outbound_form.authority_tier(),
            operation: frame_view.operation,
            correlation_id: frame_view.correlation_id,
            idempotency_key_bytes: encode_idempotency_key_block(frame_view.idempotency_key),
            payload_body: self.response_payload_body.clone(),
        }) {
            Ok(wf) => wf,
            Err(pipe_err) => {
                emit_pipe_error_event(&pipe_err);
                return Err(NamedPipeIpcError::new(NamedPipeIpcErrorConstructorParams {
                    cause: match pipe_err.cause() {
                        NamedPipeIpcErrorCause::FrameEncodingOrBoundaryViolation {
                            direction,
                            detail,
                        } => NamedPipeIpcErrorCause::FrameEncodingOrBoundaryViolation {
                            direction: *direction,
                            detail: detail.clone(),
                        },
                        NamedPipeIpcErrorCause::Win32PipeIo { .. }
                        | NamedPipeIpcErrorCause::PipeAccessDeniedOrDaclViolation { .. }
                        | NamedPipeIpcErrorCause::RemoteClientRejected { .. }
                        | NamedPipeIpcErrorCause::FirstInstanceSquattingDetected { .. }
                        | NamedPipeIpcErrorCause::TokenFileAccessOrPermissionViolation { .. }
                        | NamedPipeIpcErrorCause::PipeDeadlineExceeded { .. }
                        | NamedPipeIpcErrorCause::InnerEntropyFailure { .. }
                        | NamedPipeIpcErrorCause::DeclarationFailure(_) => {
                            NamedPipeIpcErrorCause::Win32PipeIo {
                                operation: NamedPipeOperationKind::WriteFrame,
                                win32_error_code: None,
                            }
                        }
                    },
                    unconsumed_inputs: IpcUnconsumedInputs {
                        control_principal: Some(caller_principal),
                        presence_nonce,
                    },
                })
                .into_ipc_error());
            }
        };
        if let Ok(encoded_wire) = encode_named_pipe_wire_frame(
            &EncodeNamedPipeWireFrameDeps {},
            EncodeNamedPipeWireFrameParams {
                frame_bound: params.plan_params.frame_bound(),
            },
            &wire_frame,
        ) && let Err(decode_err) = decode_untrusted_named_pipe_wire_frame(
            &DecodeNamedPipeWireFrameDeps {},
            DecodeNamedPipeWireFrameParams {
                direction: IpcFrameDirection::Outbound,
                frame_bound: params.plan_params.frame_bound(),
            },
            &encoded_wire,
        ) {
            emit_pipe_error_event(&decode_err);
            return Err(
                NamedPipeIpcError::win32_pipe_io(NamedPipeWin32IoErrorParams {
                    operation: NamedPipeOperationKind::WriteFrame,
                    win32_error_code: None,
                    unconsumed_inputs: IpcUnconsumedInputs {
                        control_principal: Some(caller_principal),
                        presence_nonce,
                    },
                })
                .into_ipc_error(),
            );
        }

        let prepared_presence_receipt = if let Some(ref info) = nonce_info {
            match prepare_presence_receipt(
                params,
                &accepted_forms,
                &frame_view,
                info,
                observed_at_unix_millis,
            ) {
                Ok(prepared) => Some(prepared),
                Err(detail) => {
                    return Err(self.value_refusal(detail, caller_principal, presence_nonce));
                }
            }
        } else {
            None
        };

        // 5. Synchronous Mutex block: acquire, check replay/overflow, commit custody, drop guard before returning.
        let mut guard = match self.runtime_state.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return Err(pre_effect_pipe_cause_error(
                    NamedPipeIpcErrorCause::Win32PipeIo {
                        operation: NamedPipeOperationKind::WriteFrame,
                        win32_error_code: None,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
        };

        let Some(next_call_count) = guard.completed_call_count.checked_add(1_u64) else {
            drop(guard);
            return Err(self.value_refusal(
                IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ArithmeticOverflow),
                caller_principal,
                presence_nonce,
            ));
        };

        if let (Some(info), Some(nonce), Some(prepared)) =
            (nonce_info, presence_nonce, prepared_presence_receipt)
        {
            let PreparedPresenceReceipt {
                receipt: presence_receipt,
                installing_principal,
            } = prepared;
            if guard.consumed_presence_nonce_digests.contains(&info.digest) {
                drop(guard);
                return Err(self.value_refusal(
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
                    return Err(self.value_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(reason),
                        caller_principal,
                        Some(recovered_nonce),
                    ));
                }
            };

            let _ = guard.pending_presence_nonces.remove(&info.digest);
            let _ = guard.consumed_presence_nonce_digests.insert(info.digest);

            #[cfg(any(test, feature = "test-support"))]
            if self.contract_scenario == NamedPipeContractScenario::PostCustodyTransportFault {
                drop(guard);
                drop(caller_principal);
                return Err(post_custody_transport_fault_error());
            }

            guard
                .recorded_consent_traces
                .push(NamedPipeConsentTraceRecord {
                    operation: frame_view.operation,
                    correlation_id: frame_view.correlation_id,
                    principal: installing_principal,
                    mode: NamedPipeConsentTraceMode::InteractiveLocalPresence {
                        confirmation_surface: info.view.allowed_surface,
                        nonce_digest: info.digest,
                    },
                    recorded_at_unix_millis: observed_at_unix_millis,
                    confirmed: true,
                });
            guard.completed_call_count = next_call_count;
            drop(guard);

            tracing::info!(
                target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                outcome = "ok",
                operation = frame_view.operation.name(),
                presence = "confirmed",
                "named-pipe IPC call completed with confirmed local presence"
            );
            return Ok(IpcOutput {
                outbound_frame,
                presence_outcome: IpcPresenceConfirmationOutcome::Confirmed(
                    IpcConfirmedPresenceOutput {
                        presence_receipt,
                        commit_receipt: commit_outcome.commit_receipt,
                    },
                ),
            });
        }

        #[cfg(any(test, feature = "test-support"))]
        if self.contract_scenario == NamedPipeContractScenario::PostCustodyTransportFault {
            drop(guard);
            drop(caller_principal);
            return Err(post_custody_transport_fault_error());
        }

        if frame_view.operation.requires_consent_trace_record()
            && let Some(principal) = principal_view.principal
        {
            guard
                .recorded_consent_traces
                .push(NamedPipeConsentTraceRecord {
                    operation: frame_view.operation,
                    correlation_id: frame_view.correlation_id,
                    principal,
                    mode: NamedPipeConsentTraceMode::ControlPrincipalUnprotected,
                    recorded_at_unix_millis: observed_at_unix_millis,
                    confirmed: true,
                });
        }
        guard.completed_call_count = next_call_count;
        drop(guard);

        tracing::info!(
            target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
            outcome = "ok",
            operation = frame_view.operation.name(),
            presence = "not_required",
            "named-pipe IPC call completed"
        );
        Ok(IpcOutput {
            outbound_frame,
            presence_outcome: IpcPresenceConfirmationOutcome::NotRequired,
        })
    }
}

impl IIpcPort for NamedPipeIpcAdapter {
    fn invoke<'a>(&'a self, params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
        let deadline_millis = params.plan_params.request_deadline_millis();
        Box::pin(async move {
            let timeout_budget = Duration::from_millis(deadline_millis);
            match tokio::time::timeout(timeout_budget, async {
                self.execute_invoke(params, payload)
            })
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    tracing::warn!(
                        target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                        setting = SETTING_REQUEST_DEADLINE_MILLIS,
                        deadline_millis,
                        outcome = "refused",
                        disposition = "pre_effect_failure",
                        "tokio timeout elapsed during named-pipe IPC call"
                    );
                    Err(IpcError::from_pre_effect_refusal(
                        PreEffectRefusalErrorParams {
                            disposition: IpcPreEffectDisposition::PreEffectFailure,
                            member_id: Some(IpcIdentifier::NamedPipe),
                            refusal_detail: IpcLiveRefusalDetail::DeadlineExceeded {
                                deadline_millis,
                            },
                            unconsumed_inputs: IpcUnconsumedInputs::empty(),
                        },
                    ))
                }
            }
        })
    }
}
