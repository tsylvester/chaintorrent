//! [`crate::port::IWalletPort`] implementation for [`WalletPortSubstitute`] with direct `tracing` span instrumentation and secret-free structured outcome events.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, IntentActionKind, IntentNonce};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::acceptance::{
    AcceptWalletFormsDeps, AcceptWalletFormsParams, AcceptWalletFormsPayload, accept_wallet_forms,
};
use crate::declaration::{
    AssembleSignedIntentParams, Caip10AccountId, WalletInputSlot, WalletOperationKind,
    WalletOutput, WalletSessionBindingReceiptParams, WalletSigningRequestView,
};
use crate::error::{
    LiveWalletRefusalDetail, RecoverableMemberWalletErrorParams, RecoverableWalletDisposition,
    WalletError, WalletFailedCapability, WalletRecoveryAction, WalletRefusedSlot,
};
use crate::port::{
    IWalletPort, WalletInvocationEnvelope, WalletPortCallFuture, WalletPortCallReturn,
    WalletPortParams, WalletPortPayload,
};

use super::diagnostics::{
    LiveRefusalEmitParams, SubstituteTelemetryTimer, emit_live_refusal,
    emit_substitute_refusal_event, emit_substitute_setting_limit_event,
    emit_substitute_success_event, encode_lower_hex,
};
use super::interface::{
    WalletPortSubstitute, WalletPortSubstituteInnerState, WalletSubstituteCallOutcome,
    WalletSubstituteResponseMode, WalletSubstituteTransportError,
    WalletSubstituteTransportFaultKind,
};
use super::substitute_checks::{
    CallAuditMeta, decode_and_check_cross_slots, record_call, synthesize_substitute_signature,
    trigger_rpc_response_ceiling_error,
};
use super::substitute_refusal_map::{map_composition_refusal, map_isolation_declaration_error};

struct AuditBase {
    operation: WalletOperationKind,
    execution_key: ExecutionStageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    target_chain_id: Caip2ChainId,
    expected_signer_account: Caip10AccountId,
    intent_nonce: Option<IntentNonce>,
    action_kind: Option<IntentActionKind>,
    signer_scheme: Option<SignatureSchemeId>,
    had_presence_ticket: bool,
}

impl AuditBase {
    fn into_meta(
        self,
        presence_ticket_committed: bool,
        outcome: WalletSubstituteCallOutcome,
    ) -> CallAuditMeta {
        CallAuditMeta {
            operation: self.operation,
            execution_key: self.execution_key,
            input_fingerprint: self.input_fingerprint,
            target_chain_id: self.target_chain_id,
            expected_signer_account: self.expected_signer_account,
            intent_nonce: self.intent_nonce,
            action_kind: self.action_kind,
            signer_scheme: self.signer_scheme,
            had_presence_ticket: self.had_presence_ticket,
            presence_ticket_committed,
            outcome,
        }
    }
}

fn record_and_emit_locked_refusal(
    state: &mut WalletPortSubstituteInnerState,
    audit: AuditBase,
    outcome: WalletSubstituteCallOutcome,
    params: LiveRefusalEmitParams,
) -> WalletError {
    record_call(state, audit.into_meta(false, outcome));
    emit_live_refusal(params)
}

impl WalletPortSubstitute {
    fn pre_lock_gate_refusal(
        &self,
        audit: AuditBase,
        recovery_action: WalletRecoveryAction,
        detail: LiveWalletRefusalDetail,
        unconsumed_presence_ticket: Option<SingleUseWrapper>,
        stage: &'static str,
        duration_micros: u64,
    ) -> WalletError {
        if let Ok(mut guard) = self.state.lock() {
            record_call(
                &mut guard,
                audit.into_meta(
                    false,
                    WalletSubstituteCallOutcome::ReceiptOrIsolationRefused,
                ),
            );
        }
        emit_live_refusal(LiveRefusalEmitParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: self.declaration.member_id(),
            recovery_action,
            detail,
            unconsumed_presence_ticket,
            stage,
            duration_micros,
        })
    }

    fn execute_sync(
        &self,
        params: WalletPortParams,
        payload: WalletPortPayload,
    ) -> WalletPortCallReturn {
        let timer = SubstituteTelemetryTimer::start();
        let member_id = self.declaration.member_id();
        let exec_key = payload.execution_context.execution_idempotency_key();
        let input_fingerprint = payload.execution_context.input_fingerprint();
        let WalletInvocationEnvelope::Fresh(mut input) = payload.envelope;
        let operation = input.operation;
        let had_presence_ticket = input.presence_ticket.is_some();
        let input_forms = input.input_forms();
        let target_chain_id = params.plan_params.target_chain_id().clone();
        let expected_signer_account = params.plan_params.expected_signer_account().clone();

        let make_base = |intent_nonce, action_kind, signer_scheme| AuditBase {
            operation,
            execution_key: exec_key,
            input_fingerprint,
            target_chain_id: target_chain_id.clone(),
            expected_signer_account: expected_signer_account.clone(),
            intent_nonce,
            action_kind,
            signer_scheme,
            had_presence_ticket,
        };

        if let Err(err) = input.validate_signing_only_isolation() {
            let detail = map_isolation_declaration_error(
                err,
                params.plan_params.presence_ticket_policy(),
                input_forms,
            );
            return Err(self.pre_lock_gate_refusal(
                make_base(None, None, None),
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                detail,
                input.presence_ticket,
                "isolation_gate",
                timer.elapsed_micros(),
            ));
        }

        if let Err(refusal) = accept_wallet_forms(
            &AcceptWalletFormsDeps,
            AcceptWalletFormsParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params.clone(),
                execution_scope: exec_key.scope_kind(),
            },
            AcceptWalletFormsPayload { input_forms },
        ) {
            let (recovery_action, detail) =
                map_composition_refusal(refusal, &params.plan_params, input_forms);
            return Err(self.pre_lock_gate_refusal(
                make_base(None, None, None),
                recovery_action,
                detail,
                input.presence_ticket,
                "acceptance_gate",
                timer.elapsed_micros(),
            ));
        }

        let decoded = match decode_and_check_cross_slots(
            &self.declaration,
            &params.plan_params,
            &input,
            input_forms,
        ) {
            Ok(decoded) => decoded,
            Err((recovery_action, detail)) => {
                return Err(self.pre_lock_gate_refusal(
                    make_base(None, None, None),
                    recovery_action,
                    detail,
                    input.presence_ticket,
                    "receipt_decode_or_cross_slot_gate",
                    timer.elapsed_micros(),
                ));
            }
        };

        let intent_nonce = decoded
            .request_view
            .as_ref()
            .map(WalletSigningRequestView::intent_nonce);
        let action_kind = decoded
            .request_view
            .as_ref()
            .map(WalletSigningRequestView::action_kind);
        let signer_scheme = Some(decoded.session_view.signer_scheme);
        let audit = make_base(intent_nonce, action_kind, signer_scheme);
        let op_capability = WalletFailedCapability::for_operation(operation);
        let deadline_millis = params.plan_params.call_bounds().signing_deadline_millis();

        let Ok(mut state) = self.state.lock() else {
            let wallet_err =
                WalletError::from_recoverable_member_error(RecoverableMemberWalletErrorParams {
                    disposition: RecoverableWalletDisposition::PreEffectFailure,
                    failed_capability: op_capability,
                    member_id,
                    recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
                    source: WalletSubstituteTransportError {
                        member_id,
                        operation,
                        fault: WalletSubstituteTransportFaultKind::ProviderDisconnected,
                        deadline_millis,
                    },
                    unconsumed_presence_ticket: input.presence_ticket,
                });
            emit_substitute_refusal_event(
                &wallet_err,
                "state_lock_poisoned",
                timer.elapsed_micros(),
            );
            return Err(wallet_err);
        };

        let locked_value_refusal = |state: &mut WalletPortSubstituteInnerState,
                                    audit: AuditBase,
                                    outcome: WalletSubstituteCallOutcome,
                                    recovery_action: WalletRecoveryAction,
                                    detail: LiveWalletRefusalDetail,
                                    ticket: Option<SingleUseWrapper>,
                                    stage: &'static str| {
            record_and_emit_locked_refusal(
                state,
                audit,
                outcome,
                LiveRefusalEmitParams {
                    disposition: RecoverableWalletDisposition::ValueRefusal,
                    failed_capability: op_capability,
                    member_id,
                    recovery_action,
                    detail,
                    unconsumed_presence_ticket: ticket,
                    stage,
                    duration_micros: timer.elapsed_micros(),
                },
            )
        };

        match state.response_mode {
            WalletSubstituteResponseMode::TransportUnavailable
            | WalletSubstituteResponseMode::SigningDeadlineExceeded => {
                let fault = match state.response_mode {
                    WalletSubstituteResponseMode::SigningDeadlineExceeded => {
                        WalletSubstituteTransportFaultKind::PromptDeadlineElapsed
                    }
                    WalletSubstituteResponseMode::TransportUnavailable
                    | WalletSubstituteResponseMode::AdmitAndSign
                    | WalletSubstituteResponseMode::RejectUserPrompt
                    | WalletSubstituteResponseMode::ExceedRpcResponseCeiling => {
                        WalletSubstituteTransportFaultKind::ProviderDisconnected
                    }
                };
                state.pre_effect_fault_count = state.pre_effect_fault_count.saturating_add(1_u64);
                record_call(
                    &mut state,
                    audit.into_meta(false, WalletSubstituteCallOutcome::PreEffectFaultRaised),
                );
                drop(state);
                if fault == WalletSubstituteTransportFaultKind::PromptDeadlineElapsed {
                    emit_substitute_setting_limit_event(
                        member_id,
                        "signing_deadline_millis",
                        deadline_millis,
                    );
                }
                let wallet_err = WalletError::from_recoverable_member_error(
                    RecoverableMemberWalletErrorParams {
                        disposition: RecoverableWalletDisposition::PreEffectFailure,
                        failed_capability: op_capability,
                        member_id,
                        recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
                        source: WalletSubstituteTransportError {
                            member_id,
                            operation,
                            fault,
                            deadline_millis,
                        },
                        unconsumed_presence_ticket: input.presence_ticket,
                    },
                );
                emit_substitute_refusal_event(
                    &wallet_err,
                    "pre_effect_transport_fault",
                    timer.elapsed_micros(),
                );
                return Err(wallet_err);
            }
            WalletSubstituteResponseMode::ExceedRpcResponseCeiling => {
                let decl_err = trigger_rpc_response_ceiling_error(&params.plan_params);
                let max_rpc_bytes =
                    u64::from(params.plan_params.call_bounds().max_rpc_response_bytes());
                state.pre_effect_fault_count = state.pre_effect_fault_count.saturating_add(1_u64);
                record_call(
                    &mut state,
                    audit.into_meta(false, WalletSubstituteCallOutcome::PreEffectFaultRaised),
                );
                drop(state);
                emit_substitute_setting_limit_event(
                    member_id,
                    "max_rpc_response_bytes",
                    max_rpc_bytes,
                );
                return Err(emit_live_refusal(LiveRefusalEmitParams {
                    disposition: RecoverableWalletDisposition::PreEffectFailure,
                    failed_capability: op_capability,
                    member_id,
                    recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
                    detail: LiveWalletRefusalDetail::DeclarationValidation {
                        error: Box::new(decl_err),
                    },
                    unconsumed_presence_ticket: input.presence_ticket,
                    stage: "rpc_response_ceiling",
                    duration_micros: timer.elapsed_micros(),
                }));
            }
            WalletSubstituteResponseMode::RejectUserPrompt => {
                state.rejected_prompt_count = state.rejected_prompt_count.saturating_add(1_u64);
                return Err(locked_value_refusal(
                    &mut state,
                    audit,
                    WalletSubstituteCallOutcome::PromptRejected,
                    WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
                    LiveWalletRefusalDetail::UserPromptRejected {
                        operation,
                        target_chain_id: Box::new(target_chain_id),
                        signer_account: Box::new(expected_signer_account),
                        intent_nonce,
                    },
                    input.presence_ticket,
                    "user_prompt_rejected",
                ));
            }
            WalletSubstituteResponseMode::AdmitAndSign => {}
        }

        let live_session_form = state.active_session.form_descriptor();
        let live_view =
            match state
                .active_session
                .decode_receipt(WalletSessionBindingReceiptParams {
                    accepted_form: live_session_form,
                }) {
                Ok(view) => view,
                Err(decl_err) => {
                    return Err(locked_value_refusal(
                        &mut state,
                        audit,
                        WalletSubstituteCallOutcome::ReceiptOrIsolationRefused,
                        WalletRecoveryAction::CorrectRequestOrAccessScope,
                        LiveWalletRefusalDetail::DeclarationValidation {
                            error: Box::new(decl_err),
                        },
                        input.presence_ticket,
                        "live_session_decode",
                    ));
                }
            };

        if live_view.active_chain_id != target_chain_id
            || live_view.active_account != expected_signer_account
        {
            state.chain_or_account_mismatch_count =
                state.chain_or_account_mismatch_count.saturating_add(1_u64);
            return Err(locked_value_refusal(
                &mut state,
                audit,
                WalletSubstituteCallOutcome::ChainOrAccountMismatched,
                WalletRecoveryAction::SwitchChainOrAccount,
                LiveWalletRefusalDetail::ChainOrAccountMismatch {
                    expected_chain_id: Box::new(target_chain_id),
                    actual_chain_id: Box::new(live_view.active_chain_id),
                    expected_account: Box::new(expected_signer_account),
                    actual_account: Box::new(live_view.active_account),
                },
                input.presence_ticket,
                "active_session_chain_or_account_mismatch",
            ));
        }

        if live_session_form != params.plan_params.expected_session_form() {
            return Err(locked_value_refusal(
                &mut state,
                audit,
                WalletSubstituteCallOutcome::ReceiptOrIsolationRefused,
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                LiveWalletRefusalDetail::ReceiptFormRefusal {
                    refused_slot: WalletRefusedSlot::Input {
                        slot: WalletInputSlot::SessionBinding,
                    },
                },
                input.presence_ticket,
                "active_session_form_mismatch",
            ));
        }

        if live_view.signer_scheme != decoded.session_view.signer_scheme
            || live_view.signer_key_commitment != decoded.session_view.signer_key_commitment
        {
            let fallback_action = action_kind.unwrap_or_else(|| {
                params
                    .plan_params
                    .allowed_actions()
                    .iter()
                    .next()
                    .copied()
                    .unwrap_or(IntentActionKind::Lock)
            });
            return Err(locked_value_refusal(
                &mut state,
                audit,
                WalletSubstituteCallOutcome::ReceiptOrIsolationRefused,
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                LiveWalletRefusalDetail::SignerAuthority {
                    action_kind: fallback_action,
                    actual_scheme: live_view.signer_scheme,
                    pq_anchor_form: input_forms.pq_rotation_anchor_form,
                    signer_commitment_form: input_forms.signer_commitment_form,
                },
                input.presence_ticket,
                "active_session_signer_mismatch",
            ));
        }

        let verified_session = state.active_session.clone();
        let signed_intent = match operation {
            WalletOperationKind::InspectActiveSession => None,
            WalletOperationKind::SignExplicitNonceIntent => {
                let Some(ref req_view) = decoded.request_view else {
                    return Err(locked_value_refusal(
                        &mut state,
                        audit,
                        WalletSubstituteCallOutcome::ReceiptOrIsolationRefused,
                        WalletRecoveryAction::CorrectRequestOrAccessScope,
                        LiveWalletRefusalDetail::ReceiptFormRefusal {
                            refused_slot: WalletRefusedSlot::Input {
                                slot: WalletInputSlot::SigningRequest,
                            },
                        },
                        input.presence_ticket,
                        "missing_signing_request",
                    ));
                };
                let signature_bytes =
                    synthesize_substitute_signature(self.signature_seed, req_view);
                match req_view
                    .assemble_signed_intent(AssembleSignedIntentParams { signature_bytes })
                {
                    Ok(signed) => Some(signed),
                    Err(decl_err) => {
                        return Err(locked_value_refusal(
                            &mut state,
                            audit,
                            WalletSubstituteCallOutcome::ReceiptOrIsolationRefused,
                            WalletRecoveryAction::CorrectRequestOrAccessScope,
                            LiveWalletRefusalDetail::DeclarationValidation {
                                error: Box::new(decl_err),
                            },
                            input.presence_ticket,
                            "assemble_signed_intent",
                        ));
                    }
                }
            }
        };

        let presence_commit_receipt = match input.presence_ticket.take() {
            Some(ticket) => match ticket.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            }) {
                Ok(receipt) => Some(receipt),
                Err(commit_err) => {
                    return Err(locked_value_refusal(
                        &mut state,
                        audit,
                        WalletSubstituteCallOutcome::ReceiptOrIsolationRefused,
                        WalletRecoveryAction::CorrectRequestOrAccessScope,
                        LiveWalletRefusalDetail::ReceiptFormRefusal {
                            refused_slot: WalletRefusedSlot::Input {
                                slot: WalletInputSlot::PresenceTicket,
                            },
                        },
                        Some(commit_err.into_unconsumed()),
                        "ticket_commit",
                    ));
                }
            },
            None => None,
        };
        let committed = presence_commit_receipt.is_some();
        if committed {
            state.committed_presence_ticket_count =
                state.committed_presence_ticket_count.saturating_add(1_u64);
        }
        let outcome = match operation {
            WalletOperationKind::InspectActiveSession => {
                state.inspected_session_count = state.inspected_session_count.saturating_add(1_u64);
                WalletSubstituteCallOutcome::SessionInspected
            }
            WalletOperationKind::SignExplicitNonceIntent => {
                if let Some(nonce) = intent_nonce {
                    state
                        .signed_nonces_by_account
                        .entry(live_view.active_account)
                        .or_default()
                        .insert(nonce);
                }
                state.signed_intent_count = state.signed_intent_count.saturating_add(1_u64);
                WalletSubstituteCallOutcome::IntentSigned
            }
        };
        record_call(&mut state, audit.into_meta(committed, outcome));
        drop(state);

        let output = WalletOutput {
            operation,
            verified_session,
            signed_intent,
            presence_commit_receipt,
        };
        emit_substitute_success_event(&output, member_id, timer.elapsed_micros());
        Ok(output)
    }
}

struct InstrumentedSubstituteFuture<'a> {
    span: tracing::Span,
    inner: WalletPortCallFuture<'a>,
}

impl Future for InstrumentedSubstituteFuture<'_> {
    type Output = WalletPortCallReturn;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let span = self.span.clone();
        span.in_scope(|| self.inner.as_mut().poll(cx))
    }
}

impl IWalletPort for WalletPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: WalletPortParams,
        payload: WalletPortPayload,
    ) -> WalletPortCallFuture<'a> {
        let exec_key = payload.execution_context.execution_idempotency_key();
        let WalletInvocationEnvelope::Fresh(ref input) = payload.envelope;
        let correlation_id_hex = encode_lower_hex(exec_key.correlation_id());
        let stage_identity_digest_hex = encode_lower_hex(exec_key.stage_identity_digest());
        let span = tracing::info_span!(
            "wallet_port.substitute.invoke",
            correlation_id = correlation_id_hex.as_str(),
            stage_identity_digest = stage_identity_digest_hex.as_str(),
            execution_scope = exec_key.execution_scope_kind().name(),
            issued_at_unix_millis = exec_key.issued_at_unix_millis(),
            operation = input.operation.name(),
            member_id = self.declaration.member_id().name(),
        );
        let inner: WalletPortCallFuture<'a> =
            Box::pin(async move { self.execute_sync(params, payload) });
        Box::pin(InstrumentedSubstituteFuture { span, inner })
    }
}
