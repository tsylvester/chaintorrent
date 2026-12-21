//! [`IIpcPort`] implementation for [`super::IpcPortSubstitute`], enforcing outer-edge states, pre-commit outbound product validation, single-use nonce consumption, `consent_trace` recording, and workspace `tracing` instrumentation.

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use tracing::Instrument;

use crate::declaration::{
    IpcDeclarationError, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView,
    IpcPresenceReceiptConstructorParams, IpcPresenceReceiptProduct, IpcPresenceReceiptView,
    IpcSlotIdentifier, PreParseFrameSizeCheckParams, SingleUsePresenceNonce,
};
use crate::error::{
    IpcError, IpcLiveRefusalDetail, IpcPostCustodyDisposition, IpcPreEffectDisposition,
    IpcUnconsumedInputs, PostCustodyMemberSourceErrorParams, PreEffectMemberSourceErrorParams,
    PreEffectRefusalErrorParams,
};
use crate::port::{
    IIpcPort, IpcCallFuture, IpcConfirmedPresenceOutput, IpcOutput, IpcPortAuthorityBinding,
    IpcPortParams, IpcPortPayload, IpcPortReturn, IpcPresenceConfirmationOutcome,
};

use super::interface::{
    IpcConsentTraceMode, IpcConsentTraceRecord, IpcPortSubstitute, IpcSubstituteFaultStage,
    IpcSubstituteServiceState, IpcSubstituteTransportError,
};
use super::interface_contract::{PreparedPresenceReceipt, ValidatedInvokeRequest};
use super::telemetry::{
    InvokeSpanMetadata, build_invoke_span, compute_duration_millis, emit_invoke_refusal_event,
    emit_invoke_success_event,
};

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

impl IpcPortSubstitute {
    fn execute_invoke(&self, params: IpcPortParams, payload: IpcPortPayload) -> IpcPortReturn {
        let member_id = self.declaration.member_id();

        // 1. Refuse zero/uninitialized observation timestamps even on direct IIpcPort::invoke calls.
        if payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(self.value_refusal(
                IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroTimestamp),
                payload.input.caller_principal,
                payload.input.presence_nonce,
            ));
        }

        // 2. Outer-edge intake and pre-effect transport states evaluated before parsing wire bytes.
        match self.service_state {
            IpcSubstituteServiceState::PreEffectTransportFault => {
                return Err(IpcError::from_pre_effect_member_source(
                    PreEffectMemberSourceErrorParams {
                        disposition: IpcPreEffectDisposition::PreEffectFailure,
                        member_id,
                        source: Box::new(IpcSubstituteTransportError {
                            member_id,
                            fault_stage: IpcSubstituteFaultStage::PreEffect,
                        }),
                        unconsumed_inputs: IpcUnconsumedInputs {
                            control_principal: Some(payload.input.caller_principal),
                            presence_nonce: payload.input.presence_nonce,
                        },
                    },
                ));
            }
            IpcSubstituteServiceState::InboundQueueSaturated => {
                let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                    max_inbound_queue_depth,
                    ..
                } = params.plan_params.frame_bound();
                return Err(self.value_refusal(
                    IpcLiveRefusalDetail::InboundQueueSaturated {
                        max_queue_depth: max_inbound_queue_depth,
                    },
                    payload.input.caller_principal,
                    payload.input.presence_nonce,
                ));
            }
            IpcSubstituteServiceState::DeadlineExceeded => {
                return Err(IpcError::from_pre_effect_refusal(
                    PreEffectRefusalErrorParams {
                        disposition: IpcPreEffectDisposition::PreEffectFailure,
                        member_id: Some(member_id),
                        refusal_detail: IpcLiveRefusalDetail::DeadlineExceeded {
                            deadline_millis: params.plan_params.request_deadline_millis(),
                        },
                        unconsumed_inputs: IpcUnconsumedInputs {
                            control_principal: Some(payload.input.caller_principal),
                            presence_nonce: payload.input.presence_nonce,
                        },
                    },
                ));
            }
            IpcSubstituteServiceState::Normal
            | IpcSubstituteServiceState::PeerCredentialsRejected
            | IpcSubstituteServiceState::PresencePromptRejected
            | IpcSubstituteServiceState::PostCustodyTransportFault => {}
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
        let member_id = self.declaration.member_id();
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
            return Err(self.value_refusal(
                map_outbound_decl_error(decl_err),
                caller_principal,
                presence_nonce,
            ));
        }

        let prepared_presence_receipt = if let Some(ref info) = nonce_info {
            let IpcPortAuthorityBinding::ControlPrincipalWithPresence(ref escalation) =
                params.authority_binding
            else {
                return Err(self.value_refusal(
                    IpcLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IpcSlotIdentifier::PresenceReceipt,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            };
            let Some(receipt_form) = accepted_forms.accepted_presence_receipt_form else {
                return Err(self.value_refusal(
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
                return Err(self.value_refusal(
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
                Ok(receipt) => Some(PreparedPresenceReceipt {
                    receipt,
                    installing_principal: escalation.control_binding.installing_principal.clone(),
                }),
                Err(decl_err) => {
                    return Err(self.value_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_principal,
                        presence_nonce,
                    ));
                }
            }
        } else {
            None
        };

        // 5. Synchronous Mutex block: acquire, validate replay/overflow, commit custody, drop guard before returning.
        let mut guard = match self.ledger.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return Err(IpcError::from_pre_effect_member_source(
                    PreEffectMemberSourceErrorParams {
                        disposition: IpcPreEffectDisposition::PreEffectFailure,
                        member_id,
                        source: Box::new(IpcSubstituteTransportError {
                            member_id,
                            fault_stage: IpcSubstituteFaultStage::LedgerLockPoisoned,
                        }),
                        unconsumed_inputs: IpcUnconsumedInputs {
                            control_principal: Some(caller_principal),
                            presence_nonce,
                        },
                    },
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

            let _ = guard.consumed_presence_nonce_digests.insert(info.digest);
            if self.service_state == IpcSubstituteServiceState::PostCustodyTransportFault {
                drop(guard);
                drop(caller_principal);
                return Err(IpcError::from_post_custody_member_source(
                    PostCustodyMemberSourceErrorParams {
                        disposition: IpcPostCustodyDisposition::SettledPostEffect,
                        member_id,
                        source: Box::new(IpcSubstituteTransportError {
                            member_id,
                            fault_stage: IpcSubstituteFaultStage::PostCustody,
                        }),
                    },
                ));
            }

            guard.recorded_consent_traces.push(IpcConsentTraceRecord {
                operation: frame_view.operation,
                correlation_id: frame_view.correlation_id,
                principal: installing_principal,
                mode: IpcConsentTraceMode::InteractiveLocalPresence {
                    confirmation_surface: info.view.allowed_surface,
                    nonce_digest: info.digest,
                },
                recorded_at_unix_millis: observed_at_unix_millis,
                confirmed: true,
            });
            guard.completed_call_count = next_call_count;
            drop(guard);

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

        if self.service_state == IpcSubstituteServiceState::PostCustodyTransportFault {
            drop(guard);
            drop(caller_principal);
            return Err(IpcError::from_post_custody_member_source(
                PostCustodyMemberSourceErrorParams {
                    disposition: IpcPostCustodyDisposition::SettledPostEffect,
                    member_id,
                    source: Box::new(IpcSubstituteTransportError {
                        member_id,
                        fault_stage: IpcSubstituteFaultStage::PostCustody,
                    }),
                },
            ));
        }

        if frame_view.operation.requires_consent_trace_record()
            && let Some(principal) = principal_view.principal
        {
            guard.recorded_consent_traces.push(IpcConsentTraceRecord {
                operation: frame_view.operation,
                correlation_id: frame_view.correlation_id,
                principal,
                mode: IpcConsentTraceMode::ControlPrincipalUnprotected,
                recorded_at_unix_millis: observed_at_unix_millis,
                confirmed: true,
            });
        }
        guard.completed_call_count = next_call_count;
        drop(guard);

        Ok(IpcOutput {
            outbound_frame,
            presence_outcome: IpcPresenceConfirmationOutcome::NotRequired,
        })
    }
}

impl IIpcPort for IpcPortSubstitute {
    fn invoke<'a>(&'a self, params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
        let duration_millis = compute_duration_millis(
            payload.idempotency_key.issued_at_unix_millis(),
            payload.observed_at_unix_millis,
        );
        let span = build_invoke_span(InvokeSpanMetadata {
            idempotency_key: payload.idempotency_key,
            member_id: self.declaration.member_id(),
            service_state: self.service_state,
            endpoint_label: params.plan_params.endpoint_label().as_str(),
            request_deadline_millis: params.plan_params.request_deadline_millis(),
            inbound_frame_form: payload.input.inbound_frame.form_descriptor(),
            caller_principal_form: payload.input.caller_principal.form_descriptor(),
            presence_nonce_form: payload
                .input
                .presence_nonce
                .as_ref()
                .map(SingleUsePresenceNonce::form_descriptor),
        });

        Box::pin(
            async move {
                let result = self.execute_invoke(params, payload);
                match &result {
                    Ok(output) => emit_invoke_success_event(output, duration_millis),
                    Err(error) => emit_invoke_refusal_event(error, duration_millis),
                }
                result
            }
            .instrument(span),
        )
    }
}
