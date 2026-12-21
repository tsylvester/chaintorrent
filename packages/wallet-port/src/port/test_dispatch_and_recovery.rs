//! Unit tests proving `IWalletPort` dynamic dispatch across `&dyn`, `Box<dyn>`, `Arc<dyn>`, and `BTreeMap<WalletIdentifier, _>` tables alongside `ContractCheckingWalletPort` test support (`IW-07`, `BS32`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams, SingleUsePayloadKind,
    SingleUseWrapper,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor, SignedIntentReceiptParams, SignedIntentView, build_caip2_chain_id,
};
use protocol_products::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use crate::declaration::{
    AssembleSignedIntentParams, WalletIdentifier, WalletInputOverrides, WalletOperationKind,
    WalletOutput, WalletSessionBindingConstructorParamsOverrides,
    WalletSessionBindingReceiptParams, WalletSessionFormDescriptor,
    WalletSigningRequestFormDescriptor, WalletSigningRequestReceiptParams,
    WalletSigningRequestView, WalletStagePlanParamsConstructorParamsOverrides, build_wallet_input,
    build_wallet_session_binding, build_wallet_stage_plan_params,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableMemberWalletErrorParams,
    RecoverableWalletDisposition, SampleWalletMemberError, WalletError, WalletFailedCapability,
    WalletRecoveryAction, WalletSecretIsolationRefusal,
};

use super::{
    IWalletPort, WalletInvocationEnvelope, WalletPortCallFuture, WalletPortCallReturn,
    WalletPortParams, WalletPortParamsOverrides, WalletPortPayload, WalletPortPayloadOverrides,
    build_wallet_port_params, build_wallet_port_payload,
};

const EVM_SECP256K1_SIGNATURE_BYTES: usize = 65;

#[derive(Clone, Debug)]
pub(super) enum TestPortMode {
    SignOrInspect,
    RejectUserPrompt,
    PreEffectTransportError(SampleWalletMemberError),
}

pub(super) struct ContractCheckingWalletPort {
    pub(super) member_id: WalletIdentifier,
    pub(super) mode: TestPortMode,
}

impl ContractCheckingWalletPort {
    fn live_value_refusal(
        member_id: WalletIdentifier,
        failed_capability: WalletFailedCapability,
        recovery_action: WalletRecoveryAction,
        detail: LiveWalletRefusalDetail,
        unconsumed_presence_ticket: Option<SingleUseWrapper>,
    ) -> WalletError {
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability,
            member_id: Some(member_id),
            recovery_action,
            detail,
            unconsumed_presence_ticket,
        })
    }
}

impl IWalletPort for ContractCheckingWalletPort {
    fn invoke<'a>(
        &'a self,
        params: WalletPortParams,
        payload: WalletPortPayload,
    ) -> WalletPortCallFuture<'a> {
        let member_id = self.member_id;
        let mode = self.mode.clone();
        Box::pin(async move {
            let WalletInvocationEnvelope::Fresh(mut input) = payload.envelope;

            if let Some(auth_token) = input.session_auth_token.as_ref() {
                let kind = auth_token.form_descriptor().material_kind();
                let custody = kind.custody_class();
                if custody == SecretCustodyClass::CustodyProtected
                    || kind != SecretMaterialKind::VerificationSecret
                {
                    return Err(Self::live_value_refusal(
                        member_id,
                        WalletFailedCapability::ReceiptAndIsolationGate,
                        WalletRecoveryAction::CorrectRequestOrAccessScope,
                        LiveWalletRefusalDetail::SecretIsolation {
                            violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                                material_kind: kind,
                                custody_class: custody,
                            },
                        },
                        input.presence_ticket.take(),
                    ));
                }
            }

            if let Some(ticket) = input.presence_ticket.as_ref() {
                let form = ticket.form_descriptor();
                if form.payload_kind() == SingleUsePayloadKind::Secret
                    || form.public_material_kind()
                        != Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce)
                {
                    return Err(Self::live_value_refusal(
                        member_id,
                        WalletFailedCapability::ReceiptAndIsolationGate,
                        WalletRecoveryAction::CorrectRequestOrAccessScope,
                        LiveWalletRefusalDetail::SecretIsolation {
                            violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                                policy: params.plan_params.presence_ticket_policy(),
                                actual_form: Some(form),
                            },
                        },
                        input.presence_ticket.take(),
                    ));
                }
            }

            let target_ns = params.plan_params.target_chain_id().namespace();
            if !member_id.admits_caip2_namespace(target_ns) {
                return Err(Self::live_value_refusal(
                    member_id,
                    WalletFailedCapability::ReceiptAndIsolationGate,
                    WalletRecoveryAction::SwitchChainOrAccount,
                    LiveWalletRefusalDetail::NamespaceOrProtocol {
                        wallet_identifier: member_id,
                        namespace: target_ns,
                        protocol: params.plan_params.expected_signing_protocol(),
                    },
                    input.presence_ticket.take(),
                ));
            }

            if let Err(err) =
                input
                    .session_binding
                    .decode_receipt(WalletSessionBindingReceiptParams {
                        accepted_form: params.plan_params.expected_session_form(),
                    })
            {
                return Err(Self::live_value_refusal(
                    member_id,
                    WalletFailedCapability::ReceiptAndIsolationGate,
                    WalletRecoveryAction::CorrectRequestOrAccessScope,
                    LiveWalletRefusalDetail::DeclarationValidation {
                        error: Box::new(err),
                    },
                    input.presence_ticket.take(),
                ));
            }

            let decoded_request = match input.signing_request.as_ref() {
                Some(req) => match req.decode_receipt(WalletSigningRequestReceiptParams {
                    accepted_form: req.form_descriptor(),
                }) {
                    Ok(view) => Some(view),
                    Err(err) => {
                        return Err(Self::live_value_refusal(
                            member_id,
                            WalletFailedCapability::ReceiptAndIsolationGate,
                            WalletRecoveryAction::CorrectRequestOrAccessScope,
                            LiveWalletRefusalDetail::DeclarationValidation {
                                error: Box::new(err),
                            },
                            input.presence_ticket.take(),
                        ));
                    }
                },
                None => None,
            };

            match mode {
                TestPortMode::RejectUserPrompt => Err(Self::live_value_refusal(
                    member_id,
                    WalletFailedCapability::for_operation(input.operation),
                    WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
                    LiveWalletRefusalDetail::UserPromptRejected {
                        operation: input.operation,
                        target_chain_id: Box::new(params.plan_params.target_chain_id().clone()),
                        signer_account: Box::new(
                            params.plan_params.expected_signer_account().clone(),
                        ),
                        intent_nonce: decoded_request
                            .as_ref()
                            .map(WalletSigningRequestView::intent_nonce),
                    },
                    input.presence_ticket.take(),
                )),
                TestPortMode::PreEffectTransportError(member_err) => {
                    Err(WalletError::from_recoverable_member_error(
                        RecoverableMemberWalletErrorParams {
                            disposition: RecoverableWalletDisposition::PreEffectFailure,
                            failed_capability: WalletFailedCapability::for_operation(
                                input.operation,
                            ),
                            member_id,
                            recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
                            source: member_err,
                            unconsumed_presence_ticket: input.presence_ticket.take(),
                        },
                    ))
                }
                TestPortMode::SignOrInspect => {
                    let signed_intent = match (input.operation, decoded_request) {
                        (WalletOperationKind::InspectActiveSession, _) => None,
                        (WalletOperationKind::SignExplicitNonceIntent, Some(view)) => {
                            let sig_bytes = match view.form_descriptor() {
                                WalletSigningRequestFormDescriptor::BaseEip712 => {
                                    vec![0x5A_u8; EVM_SECP256K1_SIGNATURE_BYTES]
                                }
                                WalletSigningRequestFormDescriptor::ChainPqSignIntent => {
                                    vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES]
                                }
                            };
                            match view.assemble_signed_intent(AssembleSignedIntentParams {
                                signature_bytes: sig_bytes,
                            }) {
                                Ok(signed) => Some(signed),
                                Err(err) => {
                                    return Err(Self::live_value_refusal(
                                        member_id,
                                        WalletFailedCapability::ExplicitNonceIntentSigning,
                                        WalletRecoveryAction::CorrectRequestOrAccessScope,
                                        LiveWalletRefusalDetail::DeclarationValidation {
                                            error: Box::new(err),
                                        },
                                        input.presence_ticket.take(),
                                    ));
                                }
                            }
                        }
                        (WalletOperationKind::SignExplicitNonceIntent, None) => None,
                    };
                    let presence_commit_receipt = match input.presence_ticket.take() {
                        Some(ticket) => match ticket.commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::OutputEmission,
                        }) {
                            Ok(receipt) => Some(receipt),
                            Err(commit_err) => {
                                return Err(Self::live_value_refusal(
                                    member_id,
                                    WalletFailedCapability::ReceiptAndIsolationGate,
                                    WalletRecoveryAction::CorrectRequestOrAccessScope,
                                    LiveWalletRefusalDetail::SecretIsolation {
                                        violation:
                                            WalletSecretIsolationRefusal::InvalidPresenceTicket {
                                                policy: params.plan_params.presence_ticket_policy(),
                                                actual_form: None,
                                            },
                                    },
                                    Some(commit_err.into_unconsumed()),
                                ));
                            }
                        },
                        None => None,
                    };
                    Ok(WalletOutput {
                        operation: input.operation,
                        verified_session: input.session_binding,
                        signed_intent,
                        presence_commit_receipt,
                    })
                }
            }
        })
    }
}

pub(super) fn poll_once(mut future: WalletPortCallFuture<'_>) -> Poll<WalletPortCallReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    future.as_mut().poll(&mut cx)
}

/// Covers: IW-07, BS32
/// Contract: IWalletPort dispatches InspectActiveSession and SignExplicitNonceIntent dynamically through &dyn IWalletPort, BTreeMap<WalletIdentifier, Box<dyn IWalletPort>>, and BTreeMap<WalletIdentifier, Arc<dyn IWalletPort>> across Base eip155 (Eip1193 and WalletConnect) and Chain_PQ chainpq (WalletConnect ML-DSA-87), emitting signed_intent: None on InspectActiveSession and unsigned-field-preserving SignedIntentProduct plus OutputEmission commit receipt on SignExplicitNonceIntent.
/// Arrange: dispatch tables keyed by WalletIdentifier holding Eip1193 and WalletConnect contract-checking ports, alongside Base InspectActiveSession, Base Eip1193 SignExplicitNonceIntent, Base WalletConnect SignExplicitNonceIntent, and Chain_PQ WalletConnect RotatePqKeyCommitment SignExplicitNonceIntent parameters and payloads.
/// Act: invoke &dyn, Box<dyn>, and Arc<dyn> ports across all four cases, poll each Send future, and decode every emitted SignedIntentProduct receipt.
/// Assert: InspectActiveSession emits signed_intent == None with OutputEmission receipt; Base Eip1193 and WalletConnect emit EvmEip712 65-byte Secp256k1 signed intents; Chain_PQ WalletConnect emits PqNativeMlDsa87 4,627-byte MlDsa87 signed intent with RotatePqKeyCommitment and unchanged chain_id, target_contract, acting_identity, intent_nonce, expires_at, digest, call_payload, and signer_key_commitment.
#[test]
fn iwallet_port_dynamic_dispatch_across_ref_box_arc_and_btreemap_table_for_base_and_chain_pq()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let eip1193_concrete = ContractCheckingWalletPort {
        member_id: WalletIdentifier::Eip1193,
        mode: TestPortMode::SignOrInspect,
    };
    let eip1193_ref: &dyn IWalletPort = &eip1193_concrete;
    let eip1193_boxed: Box<dyn IWalletPort> = Box::new(ContractCheckingWalletPort {
        member_id: WalletIdentifier::Eip1193,
        mode: TestPortMode::SignOrInspect,
    });
    let wc_boxed: Box<dyn IWalletPort> = Box::new(ContractCheckingWalletPort {
        member_id: WalletIdentifier::WalletConnect,
        mode: TestPortMode::SignOrInspect,
    });
    let boxed_table: BTreeMap<WalletIdentifier, Box<dyn IWalletPort>> = BTreeMap::from([
        (WalletIdentifier::Eip1193, eip1193_boxed),
        (WalletIdentifier::WalletConnect, wc_boxed),
    ]);
    let wc_arc: Arc<dyn IWalletPort> = Arc::new(ContractCheckingWalletPort {
        member_id: WalletIdentifier::WalletConnect,
        mode: TestPortMode::SignOrInspect,
    });
    let arc_table: BTreeMap<WalletIdentifier, Arc<dyn IWalletPort>> =
        BTreeMap::from([(WalletIdentifier::WalletConnect, wc_arc)]);

    let inspect_params = build_wallet_port_params(WalletPortParamsOverrides {
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let inspect_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: None,
        envelope: Some(WalletInvocationEnvelope::Fresh(build_wallet_input(
            WalletInputOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                ..WalletInputOverrides::default()
            },
        ))),
    });

    let base_eip1193_params = build_wallet_port_params(WalletPortParamsOverrides::default());
    let base_eip1193_payload = build_wallet_port_payload(WalletPortPayloadOverrides::default());

    let base_wc_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
            view: None,
        });
    let base_wc_params = build_wallet_port_params(WalletPortParamsOverrides {
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                expected_session_form: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let base_wc_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: None,
        envelope: Some(WalletInvocationEnvelope::Fresh(build_wallet_input(
            WalletInputOverrides {
                session_binding: Some(base_wc_session),
                ..WalletInputOverrides::default()
            },
        ))),
    });

    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_session = build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
        form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
        view: None,
    });
    let pq_params = build_wallet_port_params(WalletPortParamsOverrides {
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                target_chain_id: Some(pq_chain),
                allowed_actions: Some(BTreeSet::from([IntentActionKind::RotatePqKeyCommitment])),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let pq_input = build_wallet_input(WalletInputOverrides {
        session_binding: Some(pq_session),
        ..WalletInputOverrides::default()
    });
    let expected_pq_request = pq_input.signing_request.clone();
    let pq_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: None,
        envelope: Some(WalletInvocationEnvelope::Fresh(pq_input)),
    });

    // Act
    let inspect_poll = poll_once(eip1193_ref.invoke(inspect_params, inspect_payload));
    let Some(eip1193_port) = boxed_table.get(&WalletIdentifier::Eip1193) else {
        return Err("Eip1193 must exist in boxed dispatch table".into());
    };
    let eip1193_sign_poll =
        poll_once(eip1193_port.invoke(base_eip1193_params, base_eip1193_payload));
    let Some(wc_base_port) = boxed_table.get(&WalletIdentifier::WalletConnect) else {
        return Err("WalletConnect must exist in boxed dispatch table".into());
    };
    let wc_base_poll = poll_once(wc_base_port.invoke(base_wc_params, base_wc_payload));
    let Some(wc_pq_port) = arc_table.get(&WalletIdentifier::WalletConnect) else {
        return Err("WalletConnect must exist in arc dispatch table".into());
    };
    let wc_pq_poll = poll_once(wc_pq_port.invoke(pq_params, pq_payload));

    // Assert
    let Poll::Ready(Ok(inspect_out)) = inspect_poll else {
        return Err("expected Ready(Ok) for InspectActiveSession".into());
    };
    assert_eq!(
        inspect_out.operation,
        WalletOperationKind::InspectActiveSession
    );
    assert!(inspect_out.signed_intent.is_none());
    assert_eq!(
        inspect_out.presence_commit_receipt.map(|r| r.commit_mode),
        Some(SingleUseCommitMode::OutputEmission)
    );

    for base_poll in [eip1193_sign_poll, wc_base_poll] {
        let Poll::Ready(Ok(out)) = base_poll else {
            return Err("expected Ready(Ok) for Base SignExplicitNonceIntent".into());
        };
        let Some(signed) = out.signed_intent else {
            return Err("Base signing must emit SignedIntentProduct".into());
        };
        assert_eq!(
            signed.form_descriptor(),
            SignedIntentFormDescriptor::EvmEip712
        );
        let SignedIntentView::EvmEip712(evm_view) =
            signed.decode_receipt(SignedIntentReceiptParams {
                accepted_form: SignedIntentFormDescriptor::EvmEip712,
            })?
        else {
            return Err("expected valid EvmEip712 SignedIntentView".into());
        };
        assert_eq!(evm_view.signer_scheme, SignatureSchemeId::Secp256k1);
        assert_eq!(
            evm_view.signature_bytes.len(),
            EVM_SECP256K1_SIGNATURE_BYTES
        );
    }

    let Poll::Ready(Ok(pq_out)) = wc_pq_poll else {
        return Err("expected Ready(Ok) for Chain_PQ SignExplicitNonceIntent".into());
    };
    assert_eq!(
        pq_out.presence_commit_receipt.map(|r| r.commit_mode),
        Some(SingleUseCommitMode::OutputEmission)
    );
    let Some(pq_signed) = pq_out.signed_intent else {
        return Err("Chain_PQ signing must emit SignedIntentProduct".into());
    };
    assert_eq!(
        pq_signed.form_descriptor(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    let SignedIntentView::PqNativeMlDsa87(emitted_pq) =
        pq_signed.decode_receipt(SignedIntentReceiptParams {
            accepted_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        })?
    else {
        return Err("expected valid PqNativeMlDsa87 view".into());
    };
    let Some(orig_req) = expected_pq_request else {
        return Err("expected original Chain_PQ signing request".into());
    };
    let WalletSigningRequestView::ChainPqSignIntent(orig_view) =
        orig_req.decode_receipt(WalletSigningRequestReceiptParams {
            accepted_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
        })?
    else {
        return Err("expected original ChainPqSignIntent view".into());
    };
    assert_eq!(emitted_pq.chain_id, orig_view.chain_id.chain_id());
    assert_eq!(emitted_pq.target_contract, orig_view.target_contract);
    assert_eq!(emitted_pq.acting_identity, orig_view.acting_identity);
    assert_eq!(
        emitted_pq.action_kind,
        IntentActionKind::RotatePqKeyCommitment
    );
    assert_eq!(emitted_pq.action_kind, orig_view.action_kind);
    assert_eq!(emitted_pq.intent_nonce, orig_view.intent_nonce);
    assert_eq!(
        emitted_pq.expires_at_unix_seconds,
        orig_view.expires_at_unix_seconds
    );
    assert_eq!(
        emitted_pq.unsigned_intent_digest,
        orig_view.unsigned_intent_digest
    );
    assert_eq!(emitted_pq.call_payload, orig_view.call_payload);
    assert_eq!(emitted_pq.signer_scheme, SignatureSchemeId::MlDsa87);
    assert_eq!(
        emitted_pq.signer_key_commitment,
        orig_view.expected_signer_key_commitment
    );
    assert_eq!(emitted_pq.signature_bytes.len(), ML_DSA_87_SIGNATURE_BYTES);
    Ok(())
} // iwallet_port_dynamic_dispatch_across_ref_box_arc_and_btreemap_table_for_base_and_chain_pq
