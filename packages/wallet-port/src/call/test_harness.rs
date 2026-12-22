//! Private `#[cfg(test)]` in-memory `IWalletPort` harness and synchronous `poll_ready` helper for unit-testing [`super`].

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseCommitMode,
    SingleUseCommitParams, SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    WalletDeclarationError, WalletIdentifier, WalletOperationKind, WalletOutput,
    WalletSessionBindingReceiptParams, WalletSigningRequestReceiptParams,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableMemberWalletErrorParams,
    RecoverableWalletDisposition, SampleWalletMemberError, WalletAccessScopeRefusal, WalletError,
    WalletFailedCapability, WalletRecoveryAction,
};
use crate::port::{
    IWalletPort, WalletInvocationEnvelope, WalletPortCallFuture, WalletPortParams,
    WalletPortPayload,
};

use super::interface::WalletPortHandle;
use super::test_fixtures::{
    build_output_session, corrupt_signed_intent_for_form, sign_from_request_view,
};

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory test future must resolve on first poll"),
    }
}

pub(super) fn make_presence_ticket(bytes: &[u8]) -> SingleUseWrapper {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: bytes.len(),
        },
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })
    .expect("valid PresenceConfirmationNonce bytes construct SingleUseWrapper")
}

#[derive(Clone, Copy, Debug)]
pub(super) enum TestPortBehavior {
    Conformant,
    PropagateOpaqueMemberError {
        diagnostic_code: u16,
    },
    PropagateLiveRefusal {
        disposition: RecoverableWalletDisposition,
    },
    EmitWrongOperation,
    EmitWrongSessionForm,
    EmitCorruptSessionReceipt,
    EmitUnexpectedSignedIntentOnInspect,
    EmitMissingSignedIntentOnSign,
    EmitWrongSignedIntentForm,
    EmitCorruptSignedIntentReceipt,
    EmitAlteredUnsignedNonce,
    EmitWrongPresenceCommitReceipt,
    EmitMissingPresenceCommitReceipt,
    EmitUnexpectedPresenceCommitReceipt,
    AcceptMalformedWithoutDecoding,
    RefuseValidCallsWithPreEffect,
    DropPresenceTicketOnRefusal,
}

pub(super) struct TestWalletPort {
    pub(super) member_id: WalletIdentifier,
    pub(super) behavior: TestPortBehavior,
    pub(super) pinned_active_session: Option<crate::declaration::WalletSessionBinding>,
    pub(super) invocation_count: Arc<AtomicUsize>,
}

impl TestWalletPort {
    pub(super) fn handle(
        member_id: WalletIdentifier,
        behavior: TestPortBehavior,
    ) -> WalletPortHandle {
        Arc::new(Self {
            member_id,
            behavior,
            pinned_active_session: None,
            invocation_count: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub(super) fn handle_pinned(
        member_id: WalletIdentifier,
        active_session: crate::declaration::WalletSessionBinding,
    ) -> (WalletPortHandle, Arc<AtomicUsize>) {
        let counter = Arc::new(AtomicUsize::new(0));
        let handle = Arc::new(Self {
            member_id,
            behavior: TestPortBehavior::Conformant,
            pinned_active_session: Some(active_session),
            invocation_count: Arc::clone(&counter),
        });
        (handle, counter)
    }
}

fn live_port_refusal(
    member_id: WalletIdentifier,
    disposition: RecoverableWalletDisposition,
    failed_capability: WalletFailedCapability,
    recovery_action: WalletRecoveryAction,
    detail: LiveWalletRefusalDetail,
    unconsumed_presence_ticket: Option<SingleUseWrapper>,
) -> WalletError {
    WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition,
        failed_capability,
        member_id: Some(member_id),
        recovery_action,
        detail,
        unconsumed_presence_ticket,
    })
}

impl IWalletPort for TestWalletPort {
    fn invoke<'a>(
        &'a self,
        params: WalletPortParams,
        payload: WalletPortPayload,
    ) -> WalletPortCallFuture<'a> {
        let member_id = self.member_id;
        let behavior = self.behavior;
        let pinned_active_session = self.pinned_active_session.clone();
        self.invocation_count.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            let WalletInvocationEnvelope::Fresh(mut input) = payload.envelope;
            if let TestPortBehavior::PropagateOpaqueMemberError { diagnostic_code } = behavior {
                return Err(WalletError::from_recoverable_member_error(
                    RecoverableMemberWalletErrorParams {
                        disposition: RecoverableWalletDisposition::PreEffectFailure,
                        failed_capability: WalletFailedCapability::for_operation(input.operation),
                        member_id,
                        recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
                        source: SampleWalletMemberError {
                            member_id,
                            diagnostic_code,
                        },
                        unconsumed_presence_ticket: input.presence_ticket.take(),
                    },
                ));
            }
            if let TestPortBehavior::PropagateLiveRefusal { disposition } = behavior {
                return Err(live_port_refusal(
                    member_id,
                    disposition,
                    WalletFailedCapability::for_operation(input.operation),
                    WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
                    LiveWalletRefusalDetail::UserPromptRejected {
                        operation: input.operation,
                        target_chain_id: Box::new(params.plan_params.target_chain_id().clone()),
                        signer_account: Box::new(
                            params.plan_params.expected_signer_account().clone(),
                        ),
                        intent_nonce: None,
                    },
                    input.presence_ticket.take(),
                ));
            }
            if matches!(behavior, TestPortBehavior::RefuseValidCallsWithPreEffect) {
                return Err(live_port_refusal(
                    member_id,
                    RecoverableWalletDisposition::PreEffectFailure,
                    WalletFailedCapability::for_operation(input.operation),
                    WalletRecoveryAction::InspectTransportOrReconcileKey,
                    LiveWalletRefusalDetail::LiveLeaseConflict,
                    input.presence_ticket.take(),
                ));
            }

            let preserve_ticket = |ticket: Option<SingleUseWrapper>| {
                if matches!(behavior, TestPortBehavior::DropPresenceTicketOnRefusal) {
                    None
                } else {
                    ticket
                }
            };
            let gate_err = |action: WalletRecoveryAction,
                            detail: LiveWalletRefusalDetail,
                            ticket: Option<SingleUseWrapper>| {
                live_port_refusal(
                    member_id,
                    RecoverableWalletDisposition::ValueRefusal,
                    WalletFailedCapability::ReceiptAndIsolationGate,
                    action,
                    detail,
                    preserve_ticket(ticket),
                )
            };
            let decl_err = |err: WalletDeclarationError, ticket: Option<SingleUseWrapper>| {
                gate_err(
                    WalletRecoveryAction::CorrectRequestOrAccessScope,
                    LiveWalletRefusalDetail::DeclarationValidation {
                        error: Box::new(err),
                    },
                    ticket,
                )
            };

            if !matches!(behavior, TestPortBehavior::AcceptMalformedWithoutDecoding) {
                let session_view = input
                    .session_binding
                    .decode_receipt(WalletSessionBindingReceiptParams {
                        accepted_form: params.plan_params.expected_session_form(),
                    })
                    .map_err(|err| decl_err(err, input.presence_ticket.take()))?;
                if let Some(ref pinned_session) = pinned_active_session
                    && &input.session_binding != pinned_session
                {
                    let pinned_view = pinned_session
                        .decode_receipt(WalletSessionBindingReceiptParams {
                            accepted_form: pinned_session.form_descriptor(),
                        })
                        .expect("pinned active session decodes");
                    return Err(gate_err(
                        WalletRecoveryAction::SwitchChainOrAccount,
                        LiveWalletRefusalDetail::ChainOrAccountMismatch {
                            expected_chain_id: Box::new(pinned_view.active_chain_id),
                            actual_chain_id: Box::new(session_view.active_chain_id),
                            expected_account: Box::new(pinned_view.active_account),
                            actual_account: Box::new(session_view.active_account),
                        },
                        input.presence_ticket.take(),
                    ));
                }
                if &session_view.active_chain_id != params.plan_params.target_chain_id()
                    || &session_view.active_account != params.plan_params.expected_signer_account()
                {
                    return Err(gate_err(
                        WalletRecoveryAction::SwitchChainOrAccount,
                        LiveWalletRefusalDetail::ChainOrAccountMismatch {
                            expected_chain_id: Box::new(
                                params.plan_params.target_chain_id().clone(),
                            ),
                            actual_chain_id: Box::new(session_view.active_chain_id),
                            expected_account: Box::new(
                                params.plan_params.expected_signer_account().clone(),
                            ),
                            actual_account: Box::new(session_view.active_account),
                        },
                        input.presence_ticket.take(),
                    ));
                }
                if !params
                    .plan_params
                    .allowed_signing_schemes()
                    .contains(&session_view.signer_scheme)
                {
                    let action_kind = params
                        .plan_params
                        .allowed_actions()
                        .iter()
                        .next()
                        .copied()
                        .unwrap_or(IntentActionKind::Lock);
                    return Err(gate_err(
                        WalletRecoveryAction::CorrectRequestOrAccessScope,
                        LiveWalletRefusalDetail::SignerAuthority {
                            action_kind,
                            actual_scheme: session_view.signer_scheme,
                            pq_anchor_form: input
                                .pq_rotation_anchor
                                .as_ref()
                                .map(|a| a.form_descriptor()),
                            signer_commitment_form: input
                                .signer_key_commitment
                                .as_ref()
                                .map(|c| c.form_descriptor()),
                        },
                        input.presence_ticket.take(),
                    ));
                }
                if let Some(ref hc) = input.signer_key_commitment {
                    let hc_view = hc
                        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                            accepted_form: hc.form_descriptor(),
                        })
                        .map_err(|err| {
                            decl_err(
                                WalletDeclarationError::KeyCommitment(err),
                                input.presence_ticket.take(),
                            )
                        })?;
                    if hc_view.scheme_id != session_view.signer_scheme
                        || hc_view.commitment != session_view.signer_key_commitment
                    {
                        let action_kind = params
                            .plan_params
                            .allowed_actions()
                            .iter()
                            .next()
                            .copied()
                            .unwrap_or(IntentActionKind::Lock);
                        return Err(gate_err(
                            WalletRecoveryAction::CorrectRequestOrAccessScope,
                            LiveWalletRefusalDetail::SignerAuthority {
                                action_kind,
                                actual_scheme: hc_view.scheme_id,
                                pq_anchor_form: input
                                    .pq_rotation_anchor
                                    .as_ref()
                                    .map(|a| a.form_descriptor()),
                                signer_commitment_form: Some(hc.form_descriptor()),
                            },
                            input.presence_ticket.take(),
                        ));
                    }
                }
                if let Some(ref pq) = input.pq_rotation_anchor {
                    let _ = pq
                        .decode_receipt(PqKeyCommitmentReceiptParams {
                            accepted_form: pq.form_descriptor(),
                        })
                        .map_err(|err| {
                            decl_err(
                                WalletDeclarationError::KeyCommitment(err),
                                input.presence_ticket.take(),
                            )
                        })?;
                }
                let ticket_inspect_res = input.presence_ticket.as_ref().map(|ticket| {
                    ticket
                        .inspect_for_receipt(ReceiptInspectionParams {
                            accepted_form: ticket.form_descriptor(),
                        })
                        .map(|_| ())
                });
                if let Some(Err(err)) = ticket_inspect_res {
                    return Err(decl_err(
                        WalletDeclarationError::SingleUseWrapper(err),
                        input.presence_ticket.take(),
                    ));
                }
            }

            let signed_intent = match input.operation {
                WalletOperationKind::InspectActiveSession => {
                    if matches!(
                        behavior,
                        TestPortBehavior::EmitUnexpectedSignedIntentOnInspect
                    ) {
                        Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        ))
                    } else {
                        None
                    }
                }
                WalletOperationKind::SignExplicitNonceIntent => {
                    let req = input
                        .signing_request
                        .as_ref()
                        .expect("accepted SignExplicitNonceIntent carries signing_request");
                    if matches!(behavior, TestPortBehavior::AcceptMalformedWithoutDecoding) {
                        let expected_form = params
                            .plan_params
                            .expected_output_forms()
                            .emitted_signed_intent_form
                            .expect("SignExplicitNonceIntent has emitted form");
                        Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides {
                                form_descriptor: Some(expected_form),
                                view: None,
                            },
                        ))
                    } else {
                        let req_view = req
                            .decode_receipt(WalletSigningRequestReceiptParams {
                                accepted_form: req.form_descriptor(),
                            })
                            .map_err(|err| decl_err(err, input.presence_ticket.take()))?;
                        if &req_view.caip2_chain_id() != params.plan_params.target_chain_id()
                            || req_view.expected_signer_account()
                                != params.plan_params.expected_signer_account()
                        {
                            return Err(gate_err(
                                WalletRecoveryAction::SwitchChainOrAccount,
                                LiveWalletRefusalDetail::ChainOrAccountMismatch {
                                    expected_chain_id: Box::new(
                                        params.plan_params.target_chain_id().clone(),
                                    ),
                                    actual_chain_id: Box::new(req_view.caip2_chain_id()),
                                    expected_account: Box::new(
                                        params.plan_params.expected_signer_account().clone(),
                                    ),
                                    actual_account: Box::new(
                                        req_view.expected_signer_account().clone(),
                                    ),
                                },
                                input.presence_ticket.take(),
                            ));
                        }
                        let contract = req_view
                            .target_contract_principal()
                            .expect("decoded signing request carries valid target contract");
                        if !params
                            .plan_params
                            .allowed_target_contracts()
                            .contains(&contract)
                        {
                            return Err(gate_err(
                                WalletRecoveryAction::CorrectRequestOrAccessScope,
                                LiveWalletRefusalDetail::AccessScope {
                                    violation: WalletAccessScopeRefusal::TargetContract {
                                        target_contract: Box::new(contract),
                                        expected_principal_form: params
                                            .plan_params
                                            .expected_signing_protocol()
                                            .principal_form(),
                                    },
                                },
                                input.presence_ticket.take(),
                            ));
                        }
                        if !params
                            .plan_params
                            .allowed_actions()
                            .contains(&req_view.action_kind())
                        {
                            return Err(gate_err(
                                WalletRecoveryAction::CorrectRequestOrAccessScope,
                                LiveWalletRefusalDetail::AccessScope {
                                    violation: WalletAccessScopeRefusal::Action {
                                        action_kind: req_view.action_kind(),
                                    },
                                },
                                input.presence_ticket.take(),
                            ));
                        }
                        if !params
                            .plan_params
                            .allowed_signing_schemes()
                            .contains(&req_view.expected_signer_scheme())
                        {
                            return Err(gate_err(
                                WalletRecoveryAction::CorrectRequestOrAccessScope,
                                LiveWalletRefusalDetail::SignerAuthority {
                                    action_kind: req_view.action_kind(),
                                    actual_scheme: req_view.expected_signer_scheme(),
                                    pq_anchor_form: input
                                        .pq_rotation_anchor
                                        .as_ref()
                                        .map(|a| a.form_descriptor()),
                                    signer_commitment_form: input
                                        .signer_key_commitment
                                        .as_ref()
                                        .map(|c| c.form_descriptor()),
                                },
                                input.presence_ticket.take(),
                            ));
                        }
                        if matches!(behavior, TestPortBehavior::EmitMissingSignedIntentOnSign) {
                            None
                        } else if matches!(behavior, TestPortBehavior::EmitWrongSignedIntentForm) {
                            let wrong_form = match params
                                .plan_params
                                .expected_output_forms()
                                .emitted_signed_intent_form
                            {
                                Some(SignedIntentFormDescriptor::EvmEip712) => {
                                    SignedIntentFormDescriptor::PqNativeMlDsa87
                                }
                                Some(SignedIntentFormDescriptor::PqNativeMlDsa87) | None => {
                                    SignedIntentFormDescriptor::EvmEip712
                                }
                            };
                            Some(build_signed_intent_product(
                                SignedIntentConstructorParamsOverrides {
                                    form_descriptor: Some(wrong_form),
                                    view: None,
                                },
                            ))
                        } else if matches!(
                            behavior,
                            TestPortBehavior::EmitCorruptSignedIntentReceipt
                        ) {
                            let expected_form = params
                                .plan_params
                                .expected_output_forms()
                                .emitted_signed_intent_form
                                .expect("SignExplicitNonceIntent expects signed intent form");
                            Some(corrupt_signed_intent_for_form(expected_form))
                        } else if matches!(behavior, TestPortBehavior::EmitAlteredUnsignedNonce) {
                            Some(
                                sign_from_request_view(&req_view, true)
                                    .expect("altered signed intent encodes"),
                            )
                        } else {
                            Some(
                                sign_from_request_view(&req_view, false)
                                    .expect("conformant signed intent encodes"),
                            )
                        }
                    }
                }
            };

            let presence_commit_receipt = match input.presence_ticket.take() {
                Some(ticket) => {
                    let receipt = ticket
                        .commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::OutputEmission,
                        })
                        .expect("valid PresenceConfirmationNonce commits with OutputEmission");
                    if matches!(behavior, TestPortBehavior::EmitMissingPresenceCommitReceipt) {
                        None
                    } else if matches!(behavior, TestPortBehavior::EmitWrongPresenceCommitReceipt) {
                        Some(SingleUseCommitReceipt {
                            form_descriptor: receipt.form_descriptor,
                            commit_mode: SingleUseCommitMode::DurableStoreCustody,
                        })
                    } else {
                        Some(receipt)
                    }
                }
                None => {
                    if matches!(
                        behavior,
                        TestPortBehavior::EmitUnexpectedPresenceCommitReceipt
                    ) {
                        Some(SingleUseCommitReceipt {
                            form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                                material_kind:
                                    PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                declared_byte_length: 16,
                            },
                            commit_mode: SingleUseCommitMode::OutputEmission,
                        })
                    } else {
                        None
                    }
                }
            };

            let operation = if matches!(behavior, TestPortBehavior::EmitWrongOperation) {
                match input.operation {
                    WalletOperationKind::InspectActiveSession => {
                        WalletOperationKind::SignExplicitNonceIntent
                    }
                    WalletOperationKind::SignExplicitNonceIntent => {
                        WalletOperationKind::InspectActiveSession
                    }
                }
            } else {
                input.operation
            };

            let verified_session = build_output_session(
                behavior,
                input.session_binding,
                params.plan_params.expected_session_form(),
            );

            Ok(WalletOutput {
                operation,
                verified_session,
                signed_intent,
                presence_commit_receipt,
            })
        })
    }
}
