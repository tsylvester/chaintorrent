//! Private `#[cfg(test)]` test harness, `poll_ready`, dual-chain `WalletConnect` fixture builders, and programmable fault `IWalletPort` probes for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    ChainPqCaip2ChainIdConstructorParamsOverrides, Eip155Caip2ChainIdConstructorParamsOverrides,
    IntentActionKind, IntentNonceConstructorParamsOverrides, build_chain_pq_caip2_chain_id,
    build_eip155_caip2_chain_id, build_intent_nonce,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
    arb_pq_key_commitment_for_form,
};

use crate::call::{WalletPortHandle, WalletRegisteredMember};
use crate::declaration::{
    CanonicalWalletDeclarationParams, CanonicalWalletNamespaceProfile,
    ChainPqCaip10AccountIdConstructorParamsOverrides, ChainPqSigningRequestViewOverrides,
    Eip155Caip10AccountIdConstructorParamsOverrides, MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
    VerifiedDualChainContractSetConstructorParamsOverrides,
    WalletCallBoundsConstructorParamsOverrides, WalletIdentifier, WalletMemberDeclaration,
    WalletOperationKind, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
    WalletSessionAuthPolicy, WalletSessionBinding, WalletSessionBindingConstructorParamsOverrides,
    WalletSessionBindingViewOverrides, WalletSessionFormDescriptor, WalletSigningProtocol,
    WalletSigningRequest, WalletSigningRequestConstructorParamsOverrides,
    WalletSigningRequestFormDescriptor, WalletSigningRequestView, WalletStagePlanParams,
    WalletStagePlanParamsConstructorParamsOverrides, build_chain_pq_caip10_account_id,
    build_chain_pq_signing_request_view, build_eip155_caip10_account_id,
    build_verified_chain_pq_call_bounds, build_verified_dual_chain_contract_set,
    build_wallet_call_bounds, build_wallet_session_binding, build_wallet_session_binding_view,
    build_wallet_signing_request, build_wallet_stage_plan_params,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
    WalletError, WalletFailedCapability, WalletRecoveryAction,
};
use crate::port::{
    IWalletPort, WalletInvocationEnvelope, WalletPortCallFuture, WalletPortParams,
    WalletPortPayload,
};

use super::interface::{WalletPortContractDeps, WalletSubstituteResponseMode};
use super::mock::{
    WalletPortContractDepsOverrides, WalletPortSubstituteConfigOverrides,
    build_wallet_port_contract_deps, build_wallet_port_substitute,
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
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: bytes.len(),
        }),
        material: Some(SingleUseMaterial::Public(bytes.to_vec())),
    })
}

pub(super) struct DualChainWalletConnectFixture {
    pub(super) declaration: WalletMemberDeclaration,
    pub(super) base_session: WalletSessionBinding,
    pub(super) pq_session: WalletSessionBinding,
    pub(super) pq_plan: WalletStagePlanParams,
    pub(super) pq_request: WalletSigningRequest,
    pub(super) pq_anchor: PqKeyCommitment,
    pub(super) pq_mismatch_session: WalletSessionBinding,
    pub(super) base_mismatch_session: WalletSessionBinding,
}

pub(super) fn build_dual_chain_walletconnect_fixture() -> DualChainWalletConnectFixture {
    let base_chain = build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(8_453),
    });
    let base_account =
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(base_chain),
            address_bytes: Some([0x24_u8; EVM_PRINCIPAL_ID_BYTES]),
        });
    let pq_chain = build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
        chain_id: Some(512_001),
    });
    let pq_account =
        build_chain_pq_caip10_account_id(ChainPqCaip10AccountIdConstructorParamsOverrides {
            chain_id: Some(pq_chain.clone()),
            address_bytes: Some([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
        });

    let evm_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x19_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let pq_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x91_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });

    let contracts = build_verified_dual_chain_contract_set(
        VerifiedDualChainContractSetConstructorParamsOverrides {
            base_contracts: Some(BTreeSet::from([evm_contract])),
            chain_pq_contracts: Some(BTreeSet::from([pq_contract.clone()])),
        },
    );
    let call_bounds = build_verified_chain_pq_call_bounds(Default::default());

    let declaration = WalletMemberDeclaration::from_profile(CanonicalWalletDeclarationParams {
        profile: CanonicalWalletNamespaceProfile::WalletConnectDualChain {
            base_account: Box::new(base_account.clone()),
            chain_pq_account: Box::new(pq_account.clone()),
            contracts,
            call_bounds,
        },
        primary_action: IntentActionKind::Lock,
        additional_actions: BTreeSet::from([IntentActionKind::RotatePqKeyCommitment]),
        session_auth_policy: WalletSessionAuthPolicy::MemoryOnlyVerificationToken,
        declared_inner_families: BTreeSet::new(),
    });

    let base_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
            view: Some(build_wallet_session_binding_view(
                WalletSessionBindingViewOverrides {
                    wallet_identifier: Some(WalletIdentifier::WalletConnect),
                    active_chain_id: Some(base_account.chain_id().as_caip2_chain_id().clone()),
                    active_account: Some(base_account.as_caip10_account_id().clone()),
                    signing_protocol: Some(WalletSigningProtocol::Eip712TypedDataV4),
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    signer_key_commitment: Some([0x55_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            )),
        });

    let pq_session = build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
        form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
        view: Some(build_wallet_session_binding_view(
            WalletSessionBindingViewOverrides {
                wallet_identifier: Some(WalletIdentifier::WalletConnect),
                active_chain_id: Some(pq_account.chain_id().as_caip2_chain_id().clone()),
                active_account: Some(pq_account.as_caip10_account_id().clone()),
                signing_protocol: Some(WalletSigningProtocol::ChainPqCtSignIntent),
                signer_scheme: Some(SignatureSchemeId::MlDsa87),
                signer_key_commitment: Some([0x66_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        )),
    });

    let pq_plan = build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
        operation: Some(WalletOperationKind::SignExplicitNonceIntent),
        target_chain_id: Some(pq_account.chain_id().as_caip2_chain_id().clone()),
        expected_signing_protocol: Some(WalletSigningProtocol::ChainPqCtSignIntent),
        expected_session_form: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
        expected_signing_request_form: Some(Some(
            WalletSigningRequestFormDescriptor::ChainPqSignIntent,
        )),
        expected_signer_account: Some(pq_account.as_caip10_account_id().clone()),
        allowed_target_contracts: Some(BTreeSet::from([pq_contract])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::RotatePqKeyCommitment])),
        allowed_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
        pq_anchor_requirement: Some(WalletPqAnchorRequirement::RotationGuardedMlDsa87),
        presence_ticket_policy: Some(WalletPresenceTicketPolicy::OptionalPublicPresenceNonce),
        session_auth_policy: Some(WalletSessionAuthPolicy::MemoryOnlyVerificationToken),
        call_bounds: Some(build_wallet_call_bounds(
            WalletCallBoundsConstructorParamsOverrides {
                max_rpc_response_bytes: Some(MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES),
                ..Default::default()
            },
        )),
    });

    let pq_request = build_wallet_signing_request(WalletSigningRequestConstructorParamsOverrides {
        form_descriptor: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
        view: Some(WalletSigningRequestView::ChainPqSignIntent(
            build_chain_pq_signing_request_view(ChainPqSigningRequestViewOverrides {
                chain_id: Some(pq_chain),
                target_contract: Some([0x91_u8; BYTES64_IDENTIFIER_BYTES]),
                expected_signer_account: Some(pq_account),
                action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                    replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
                    counter: Some(7),
                })),
                expected_signer_key_commitment: Some([0x66_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
        )),
    });

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x33_u8; 32]),
    );
    let pq_anchor =
        arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
            .new_tree(&mut runner)
            .expect("pq anchor tree")
            .current();

    let pq_mismatch_chain =
        build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
            chain_id: Some(512_999),
        });
    let pq_mismatch_account =
        build_chain_pq_caip10_account_id(ChainPqCaip10AccountIdConstructorParamsOverrides {
            chain_id: Some(pq_mismatch_chain),
            address_bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
        });
    let pq_mismatch_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
            view: Some(build_wallet_session_binding_view(
                WalletSessionBindingViewOverrides {
                    wallet_identifier: Some(WalletIdentifier::WalletConnect),
                    active_chain_id: Some(
                        pq_mismatch_account.chain_id().as_caip2_chain_id().clone(),
                    ),
                    active_account: Some(pq_mismatch_account.as_caip10_account_id().clone()),
                    signing_protocol: Some(WalletSigningProtocol::ChainPqCtSignIntent),
                    signer_scheme: Some(SignatureSchemeId::MlDsa87),
                    signer_key_commitment: Some([0x66_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            )),
        });

    let base_mismatch_chain =
        build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
            chain_id: Some(10),
        });
    let base_mismatch_account =
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(base_mismatch_chain),
            address_bytes: Some([0xAB_u8; EVM_PRINCIPAL_ID_BYTES]),
        });
    let base_mismatch_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
            view: Some(build_wallet_session_binding_view(
                WalletSessionBindingViewOverrides {
                    wallet_identifier: Some(WalletIdentifier::WalletConnect),
                    active_chain_id: Some(
                        base_mismatch_account.chain_id().as_caip2_chain_id().clone(),
                    ),
                    active_account: Some(base_mismatch_account.as_caip10_account_id().clone()),
                    signing_protocol: Some(WalletSigningProtocol::Eip712TypedDataV4),
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    signer_key_commitment: Some([0x55_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            )),
        });

    DualChainWalletConnectFixture {
        declaration,
        base_session,
        pq_session,
        pq_plan,
        pq_request,
        pq_anchor,
        pq_mismatch_session,
        base_mismatch_session,
    }
}

pub(super) fn build_wc_port_contract_deps(
    declaration: &WalletMemberDeclaration,
    active_session: &WalletSessionBinding,
    mismatch_session: &WalletSessionBinding,
) -> WalletPortContractDeps {
    let ready = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
        declaration: Some(declaration.clone()),
        active_session: Some(active_session.clone()),
        response_mode: Some(WalletSubstituteResponseMode::AdmitAndSign),
        signature_seed: Some([0x71_u8; 32]),
    });
    let mismatch = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
        declaration: Some(declaration.clone()),
        active_session: Some(mismatch_session.clone()),
        response_mode: Some(WalletSubstituteResponseMode::AdmitAndSign),
        signature_seed: Some([0x72_u8; 32]),
    });
    let reject = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
        declaration: Some(declaration.clone()),
        active_session: Some(active_session.clone()),
        response_mode: Some(WalletSubstituteResponseMode::RejectUserPrompt),
        signature_seed: Some([0x73_u8; 32]),
    });
    let fault = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
        declaration: Some(declaration.clone()),
        active_session: Some(active_session.clone()),
        response_mode: Some(WalletSubstituteResponseMode::SigningDeadlineExceeded),
        signature_seed: Some([0x74_u8; 32]),
    });
    build_wallet_port_contract_deps(WalletPortContractDepsOverrides {
        ready_member: Some(WalletRegisteredMember {
            declaration: declaration.clone(),
            port: Arc::new(ready),
        }),
        chain_or_account_mismatch_port: Some(Arc::new(mismatch)),
        user_rejection_port: Some(Arc::new(reject)),
        pre_effect_fault_port: Some(Arc::new(fault)),
    })
}

#[derive(Clone, Copy, Debug)]
pub(super) enum MisbehavingPortKind {
    WrongRefusalDisposition,
    WrongRefusalDetail,
    DropPresenceTicket,
    AlterPresenceTicket,
}

pub(super) struct MisbehavingWrapperPort {
    pub(super) inner: WalletPortHandle,
    pub(super) kind: MisbehavingPortKind,
}

impl IWalletPort for MisbehavingWrapperPort {
    fn invoke<'a>(
        &'a self,
        params: WalletPortParams,
        payload: WalletPortPayload,
    ) -> WalletPortCallFuture<'a> {
        let inner = Arc::clone(&self.inner);
        let kind = self.kind;
        Box::pin(async move {
            let WalletInvocationEnvelope::Fresh(input) = payload.envelope;
            match kind {
                MisbehavingPortKind::WrongRefusalDisposition => Err(
                    WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
                        disposition: RecoverableWalletDisposition::PreEffectFailure,
                        failed_capability: WalletFailedCapability::for_operation(input.operation),
                        member_id: Some(WalletIdentifier::Eip1193),
                        recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
                        detail: LiveWalletRefusalDetail::LiveLeaseConflict,
                        unconsumed_presence_ticket: input.presence_ticket,
                    }),
                ),
                MisbehavingPortKind::WrongRefusalDetail => Err(WalletError::from_live_refusal(
                    LiveWalletRefusalErrorParams {
                        disposition: RecoverableWalletDisposition::ValueRefusal,
                        failed_capability: WalletFailedCapability::for_operation(input.operation),
                        member_id: Some(WalletIdentifier::Eip1193),
                        recovery_action: WalletRecoveryAction::SwitchChainOrAccount,
                        detail: LiveWalletRefusalDetail::LiveLeaseConflict,
                        unconsumed_presence_ticket: input.presence_ticket,
                    },
                )),
                MisbehavingPortKind::DropPresenceTicket => {
                    let result = inner
                        .invoke(
                            params,
                            WalletPortPayload {
                                execution_context: payload.execution_context,
                                envelope: WalletInvocationEnvelope::Fresh(input),
                            },
                        )
                        .await;
                    match result {
                        Ok(output) => Ok(output),
                        Err(err) => {
                            let parts = err.into_parts();
                            Err(WalletError::from_live_refusal(
                                LiveWalletRefusalErrorParams {
                                    disposition: match parts.disposition {
                                        crate::error::WalletDisposition::PreEffectFailure => {
                                            RecoverableWalletDisposition::PreEffectFailure
                                        }
                                        crate::error::WalletDisposition::ValueRefusal
                                        | crate::error::WalletDisposition::SettledPostEffectFailure
                                        | crate::error::WalletDisposition::AmbiguousInFlightFailure => {
                                            RecoverableWalletDisposition::ValueRefusal
                                        }
                                    },
                                    failed_capability: parts.failed_capability,
                                    member_id: parts.member_id,
                                    recovery_action: parts.recovery_action,
                                    detail: LiveWalletRefusalDetail::UserPromptRejected {
                                        operation: WalletOperationKind::InspectActiveSession,
                                        target_chain_id: Box::new(
                                            crate::declaration::build_wallet_session_binding(
                                                Default::default(),
                                            )
                                            .decode_receipt(
                                                crate::declaration::WalletSessionBindingReceiptParams {
                                                    accepted_form:
                                                        WalletSessionFormDescriptor::Eip1193BaseEip712,
                                                },
                                            )
                                            .expect("default session")
                                            .active_chain_id,
                                        ),
                                        signer_account: Box::new(
                                            crate::declaration::build_wallet_session_binding(
                                                Default::default(),
                                            )
                                            .decode_receipt(
                                                crate::declaration::WalletSessionBindingReceiptParams {
                                                    accepted_form:
                                                        WalletSessionFormDescriptor::Eip1193BaseEip712,
                                                },
                                            )
                                            .expect("default session")
                                            .active_account,
                                        ),
                                        intent_nonce: None,
                                    },
                                    unconsumed_presence_ticket: None,
                                },
                            ))
                        }
                    }
                }
                MisbehavingPortKind::AlterPresenceTicket => {
                    let result = inner
                        .invoke(
                            params,
                            WalletPortPayload {
                                execution_context: payload.execution_context,
                                envelope: WalletInvocationEnvelope::Fresh(input),
                            },
                        )
                        .await;
                    match result {
                        Ok(output) => Ok(output),
                        Err(err) => {
                            let parts = err.into_parts();
                            let altered = make_presence_ticket(&[0xFF_u8; 16]);
                            let detail = match parts.cause {
                                crate::error::WalletErrorCause::RefusalDetail(
                                    crate::error::WalletRefusalDetail::UserPromptRejected {
                                        operation,
                                        target_chain_id,
                                        signer_account,
                                        intent_nonce,
                                    },
                                ) => LiveWalletRefusalDetail::UserPromptRejected {
                                    operation,
                                    target_chain_id,
                                    signer_account,
                                    intent_nonce,
                                },
                                crate::error::WalletErrorCause::RefusalDetail(_)
                                | crate::error::WalletErrorCause::MemberSource(_) => {
                                    LiveWalletRefusalDetail::LiveLeaseConflict
                                }
                            };
                            Err(WalletError::from_live_refusal(
                                LiveWalletRefusalErrorParams {
                                    disposition: RecoverableWalletDisposition::ValueRefusal,
                                    failed_capability: parts.failed_capability,
                                    member_id: parts.member_id,
                                    recovery_action: parts.recovery_action,
                                    detail,
                                    unconsumed_presence_ticket: Some(altered),
                                },
                            ))
                        }
                    }
                }
            }
        })
    }
}
