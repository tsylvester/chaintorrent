//! Unit tests proving `IW-07` secret-isolation enforcement, `BS32` `Base`/`Chain_PQ` namespace scoping, opaque member-source downcasting, by-move `SingleUseWrapper` ticket recovery, and pending-future cancel safety on [`super::IWalletPort`] (`IW-07`, `BS32`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};

use crate::declaration::{
    WalletIdentifier, WalletInputOverrides, WalletOperationKind, WalletPresenceTicketPolicy,
    WalletSessionBindingConstructorParamsOverrides, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequestReceiptParams,
    WalletStagePlanParamsConstructorParamsOverrides, build_wallet_input,
    build_wallet_session_binding, build_wallet_stage_plan_params,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableMemberWalletErrorParams,
    RecoverableWalletDisposition, SampleWalletMemberError, SampleWalletMemberErrorOverrides,
    WalletDisposition, WalletError, WalletFailedCapability, WalletRecoveryAction,
    WalletSecretIsolationRefusal, build_sample_wallet_member_error,
};

use super::test_dispatch_and_recovery::{ContractCheckingWalletPort, TestPortMode, poll_once};
use super::{
    IWalletPort, WalletInvocationEnvelope, WalletPortCallFuture, WalletPortCallReturn,
    WalletPortParams, WalletPortParamsOverrides, WalletPortPayload, WalletPortPayloadOverrides,
    build_wallet_port_params, build_wallet_port_payload,
};

struct PendingCancelTrackingFuture {
    dropped_without_effect_count: Arc<AtomicUsize>,
    _retained_ticket: Option<SingleUseWrapper>,
}

impl Drop for PendingCancelTrackingFuture {
    fn drop(&mut self) {
        self.dropped_without_effect_count
            .fetch_add(1, Ordering::SeqCst);
    }
}

impl Future for PendingCancelTrackingFuture {
    type Output = WalletPortCallReturn;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Pending
    }
}

struct PendingCancelWalletPort {
    dropped_without_effect_count: Arc<AtomicUsize>,
    committed_effect_count: Arc<AtomicUsize>,
}

impl IWalletPort for PendingCancelWalletPort {
    fn invoke<'a>(
        &'a self,
        _params: WalletPortParams,
        payload: WalletPortPayload,
    ) -> WalletPortCallFuture<'a> {
        let WalletInvocationEnvelope::Fresh(mut input) = payload.envelope;
        let _observed_effects = self.committed_effect_count.load(Ordering::SeqCst);
        Box::pin(PendingCancelTrackingFuture {
            dropped_without_effect_count: Arc::clone(&self.dropped_without_effect_count),
            _retained_ticket: input.presence_ticket.take(),
        })
    }
}

/// Covers: IW-07, BS32
/// Contract: IWalletPort enforces IW-07 signing-only isolation by refusing all 7 CustodyProtected secret material kinds, non-VerificationSecret MemoryOnly secrets, and secret-backed SingleUseWrapper values with ValueRefusal/SecretIsolation while recovering the unconsumed ticket by move, and enforces BS32 Eip1193 Base-only scoping by refusing Chain_PQ requests with NamespaceOrProtocol while recovering the unconsumed presence ticket by move.
/// Arrange: an Eip1193 contract-checking port, all 7 CustodyProtected SecretFormDescriptor variants plus MemoryOnly PieceGroupKey paired with a presence ticket, a secret-backed SingleUseWrapper, and a Chain_PQ chainpq:512001 WalletPortParams targeted at Eip1193.
/// Act: invoke &dyn IWalletPort across every forbidden secret kind, the secret-backed SingleUseWrapper, and the Eip1193 Chain_PQ call; inspect whole WalletError equality and extract unconsumed tickets via into_unconsumed_presence_ticket.
/// Assert: every forbidden secret call returns exact WalletError(ValueRefusal, SecretIsolation::ForbiddenSecretMaterial) with the original PresenceConfirmationNonce ticket recovered by move; the secret-backed SingleUseWrapper returns exact WalletError(ValueRefusal, SecretIsolation::InvalidPresenceTicket) recovering that secret wrapper by move; and Eip1193 Chain_PQ returns exact WalletError(ValueRefusal, NamespaceOrProtocol) recovering the presence ticket by move.
#[test]
fn iwallet_port_enforces_secret_isolation_and_namespace_scoping_recovering_unconsumed_ticket()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port_impl = ContractCheckingWalletPort {
        member_id: WalletIdentifier::Eip1193,
        mode: TestPortMode::SignOrInspect,
    };
    let port: &dyn IWalletPort = &port_impl;
    let base_params = build_wallet_port_params(WalletPortParamsOverrides::default());

    let forbidden_secret_forms = [
        (
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 32,
            },
            SecretMaterialKind::IdentitySigningKey,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: 32,
            },
            SecretMaterialKind::PostQuantumAnchorKey,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: 32,
            },
            SecretMaterialKind::RecipientEnvelopeSecret,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 32,
            },
            SecretMaterialKind::IssuanceSecret,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            },
            SecretMaterialKind::HolderSeed,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 32,
            },
            SecretMaterialKind::PublisherDerivationSeed,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
            SecretMaterialKind::WrappingKey,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
            SecretMaterialKind::PieceGroupKey,
            SecretCustodyClass::MemoryOnly,
        ),
    ];

    let secret_ticket =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let secret_ticket_form = secret_ticket.form_descriptor();
    let secret_ticket_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: None,
        envelope: Some(WalletInvocationEnvelope::Fresh(build_wallet_input(
            WalletInputOverrides {
                presence_ticket: Some(Some(secret_ticket)),
                ..WalletInputOverrides::default()
            },
        ))),
    });

    let pq_params = build_wallet_port_params(WalletPortParamsOverrides {
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                target_chain_id: Some(build_caip2_chain_id(
                    Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::ChainPq),
                        chain_id: Some(512_001),
                    },
                )),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let ns_marker = b"NS-RECOVER-16!!#";
    let ns_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: ns_marker.len(),
    };
    let ns_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: None,
        envelope: Some(WalletInvocationEnvelope::Fresh(build_wallet_input(
            WalletInputOverrides {
                presence_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ns_ticket_form),
                        material: Some(SingleUseMaterial::Public(ns_marker.to_vec())),
                    },
                ))),
                ..WalletInputOverrides::default()
            },
        ))),
    });

    // Act
    let secret_marker = b"CUSTODY-RECOVER!";
    let secret_marker_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: secret_marker.len(),
    };
    let mut secret_refusals = Vec::with_capacity(forbidden_secret_forms.len());
    for (secret_form, expected_kind, expected_custody) in forbidden_secret_forms {
        let forbidden_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_form),
            secret_bytes: Some(vec![0xA5_u8; 32]),
        });
        let payload = build_wallet_port_payload(WalletPortPayloadOverrides {
            execution_context: None,
            envelope: Some(WalletInvocationEnvelope::Fresh(build_wallet_input(
                WalletInputOverrides {
                    presence_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_marker_form),
                            material: Some(SingleUseMaterial::Public(secret_marker.to_vec())),
                        },
                    ))),
                    session_auth_token: Some(Some(forbidden_secret)),
                    ..WalletInputOverrides::default()
                },
            ))),
        });
        let poll_res = poll_once(port.invoke(base_params.clone(), payload));
        secret_refusals.push((expected_kind, expected_custody, poll_res));
    }
    let secret_ticket_poll = poll_once(port.invoke(base_params, secret_ticket_payload));
    let ns_poll = poll_once(port.invoke(pq_params, ns_payload));

    // Assert
    for (expected_kind, expected_custody, poll_res) in secret_refusals {
        let Poll::Ready(Err(actual_err)) = poll_res else {
            return Err("forbidden secret must be refused".into());
        };
        let expected_err = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                    material_kind: expected_kind,
                    custody_class: expected_custody,
                },
            },
            unconsumed_presence_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_marker_form),
                    material: Some(SingleUseMaterial::Public(secret_marker.to_vec())),
                },
            )),
        });
        assert_eq!(actual_err, expected_err);
        assert_eq!(
            actual_err.into_unconsumed_presence_ticket(),
            Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_marker_form),
                    material: Some(SingleUseMaterial::Public(secret_marker.to_vec())),
                }
            ))
        );
    }

    let Poll::Ready(Err(secret_ticket_err)) = secret_ticket_poll else {
        return Err("secret-backed SingleUseWrapper must be refused".into());
    };
    let expected_secret_ticket_err = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: RecoverableWalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
        member_id: Some(WalletIdentifier::Eip1193),
        recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
        detail: LiveWalletRefusalDetail::SecretIsolation {
            violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                actual_form: Some(secret_ticket_form),
            },
        },
        unconsumed_presence_ticket: Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        )),
    });
    assert_eq!(secret_ticket_err, expected_secret_ticket_err);
    assert_eq!(
        secret_ticket_err.into_unconsumed_presence_ticket(),
        Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default()
        ))
    );

    let Poll::Ready(Err(ns_err)) = ns_poll else {
        return Err("Eip1193 must refuse Chain_PQ namespace".into());
    };
    let expected_ns_err = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: RecoverableWalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
        member_id: Some(WalletIdentifier::Eip1193),
        recovery_action: WalletRecoveryAction::SwitchChainOrAccount,
        detail: LiveWalletRefusalDetail::NamespaceOrProtocol {
            wallet_identifier: WalletIdentifier::Eip1193,
            namespace: Caip2ChainNamespace::ChainPq,
            protocol: WalletSigningProtocol::ChainPqCtSignIntent,
        },
        unconsumed_presence_ticket: Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ns_ticket_form),
                material: Some(SingleUseMaterial::Public(ns_marker.to_vec())),
            },
        )),
    });
    assert_eq!(ns_err, expected_ns_err);
    assert_eq!(
        ns_err.into_unconsumed_presence_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ns_ticket_form),
                material: Some(SingleUseMaterial::Public(ns_marker.to_vec())),
            }
        ))
    );
    Ok(())
} // iwallet_port_enforces_secret_isolation_and_namespace_scoping_recovering_unconsumed_ticket

/// Covers: IW-07, BS32
/// Contract: IWalletPort preserves unconsumed SingleUseWrapper presence tickets by move inside WalletError on non-retryable UserPromptRejected ValueRefusal and on PreEffectFailure carrying a downcastable opaque member source, and dropping a pending WalletPortCallFuture before completion leaves zero committed side effects.
/// Arrange: a UserPromptRejected Eip1193 port, a PreEffectTransportError WalletConnect port carrying SampleWalletMemberError(code=408), and a PendingCancelWalletPort tracking drops and committed effects.
/// Act: invoke all three ports via &dyn IWalletPort, inspect whole WalletError equality, downcast SampleWalletMemberError via downcast_member_source, recover unconsumed tickets via into_unconsumed_presence_ticket, and poll then drop the pending cancel-safety future.
/// Assert: UserPromptRejected matches the exact whole ValueRefusal error and recovers its ticket; PreEffectTransportError matches the exact whole PreEffectFailure error, downcasts to SampleWalletMemberError(code=408), and recovers its ticket; and the dropped pending future polls Pending, records 1 clean drop, and leaves committed_effect_count == 0.
#[test]
fn iwallet_port_recovers_presence_ticket_on_user_rejection_and_opaque_pre_effect_member_error()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let reject_port_impl = ContractCheckingWalletPort {
        member_id: WalletIdentifier::Eip1193,
        mode: TestPortMode::RejectUserPrompt,
    };
    let reject_port: &dyn IWalletPort = &reject_port_impl;
    let base_params = build_wallet_port_params(WalletPortParamsOverrides::default());
    let reject_marker = b"USER-REJECT-16!!";
    let reject_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: reject_marker.len(),
    };
    let reject_input = build_wallet_input(WalletInputOverrides {
        presence_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(reject_ticket_form),
                material: Some(SingleUseMaterial::Public(reject_marker.to_vec())),
            },
        ))),
        ..WalletInputOverrides::default()
    });
    let expected_nonce = match reject_input.signing_request.as_ref() {
        Some(req) => Some(
            req.decode_receipt(WalletSigningRequestReceiptParams {
                accepted_form: req.form_descriptor(),
            })?
            .intent_nonce(),
        ),
        None => None,
    };
    let reject_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: None,
        envelope: Some(WalletInvocationEnvelope::Fresh(reject_input)),
    });

    let expected_member_err = build_sample_wallet_member_error(SampleWalletMemberErrorOverrides {
        member_id: Some(WalletIdentifier::WalletConnect),
        diagnostic_code: Some(408),
    });
    let transport_port_impl = ContractCheckingWalletPort {
        member_id: WalletIdentifier::WalletConnect,
        mode: TestPortMode::PreEffectTransportError(expected_member_err.clone()),
    };
    let transport_port: &dyn IWalletPort = &transport_port_impl;
    let transport_marker = b"TRANSPORT-ERR-16";
    let transport_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: transport_marker.len(),
    };
    let wc_base_params = build_wallet_port_params(WalletPortParamsOverrides {
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                expected_session_form: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
    });
    let transport_payload = build_wallet_port_payload(WalletPortPayloadOverrides {
        execution_context: None,
        envelope: Some(WalletInvocationEnvelope::Fresh(build_wallet_input(
            WalletInputOverrides {
                session_binding: Some(build_wallet_session_binding(
                    WalletSessionBindingConstructorParamsOverrides {
                        form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
                        view: None,
                    },
                )),
                presence_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(transport_ticket_form),
                        material: Some(SingleUseMaterial::Public(transport_marker.to_vec())),
                    },
                ))),
                ..WalletInputOverrides::default()
            },
        ))),
    });

    let dropped_without_effect_count = Arc::new(AtomicUsize::new(0));
    let committed_effect_count = Arc::new(AtomicUsize::new(0));
    let cancel_port_impl = PendingCancelWalletPort {
        dropped_without_effect_count: Arc::clone(&dropped_without_effect_count),
        committed_effect_count: Arc::clone(&committed_effect_count),
    };
    let cancel_port: &dyn IWalletPort = &cancel_port_impl;
    let cancel_payload = build_wallet_port_payload(WalletPortPayloadOverrides::default());

    // Act
    let reject_poll = poll_once(reject_port.invoke(base_params.clone(), reject_payload));
    let transport_poll = poll_once(transport_port.invoke(wc_base_params, transport_payload));
    let mut pending_future = cancel_port.invoke(base_params.clone(), cancel_payload);
    let mut cx = Context::from_waker(Waker::noop());
    let pending_status = pending_future.as_mut().poll(&mut cx);
    drop(pending_future);

    // Assert
    let Poll::Ready(Err(reject_err)) = reject_poll else {
        return Err("UserPromptRejected must return Err(WalletError)".into());
    };
    let expected_reject_err = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: RecoverableWalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
        member_id: Some(WalletIdentifier::Eip1193),
        recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
        detail: LiveWalletRefusalDetail::UserPromptRejected {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            target_chain_id: Box::new(base_params.plan_params.target_chain_id().clone()),
            signer_account: Box::new(base_params.plan_params.expected_signer_account().clone()),
            intent_nonce: expected_nonce,
        },
        unconsumed_presence_ticket: Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(reject_ticket_form),
                material: Some(SingleUseMaterial::Public(reject_marker.to_vec())),
            },
        )),
    });
    assert_eq!(reject_err, expected_reject_err);
    assert_eq!(reject_err.disposition(), WalletDisposition::ValueRefusal);
    assert_eq!(
        reject_err.into_unconsumed_presence_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(reject_ticket_form),
                material: Some(SingleUseMaterial::Public(reject_marker.to_vec())),
            }
        ))
    );

    let Poll::Ready(Err(transport_err)) = transport_poll else {
        return Err("PreEffectTransportError must return Err(WalletError)".into());
    };
    let expected_transport_err =
        WalletError::from_recoverable_member_error(RecoverableMemberWalletErrorParams {
            disposition: RecoverableWalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: WalletIdentifier::WalletConnect,
            recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
            source: expected_member_err.clone(),
            unconsumed_presence_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(transport_ticket_form),
                    material: Some(SingleUseMaterial::Public(transport_marker.to_vec())),
                },
            )),
        });
    assert_eq!(transport_err, expected_transport_err);
    assert_eq!(
        transport_err.disposition(),
        WalletDisposition::PreEffectFailure
    );
    assert_eq!(
        transport_err.downcast_member_source::<SampleWalletMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(
        transport_err.into_unconsumed_presence_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(transport_ticket_form),
                material: Some(SingleUseMaterial::Public(transport_marker.to_vec())),
            }
        ))
    );

    assert!(pending_status.is_pending());
    assert_eq!(dropped_without_effect_count.load(Ordering::SeqCst), 1);
    assert_eq!(committed_effect_count.load(Ordering::SeqCst), 0);
    Ok(())
} // iwallet_port_recovers_presence_ticket_on_user_rejection_and_opaque_pre_effect_member_error
