//! Unit tests covering isolation, acceptance, receipt-decode, cross-slot, and active-session mismatch refusal branches of [`super::WalletPortSubstitute`].

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, Eip155Caip2ChainIdConstructorParamsOverrides, IntentActionKind,
    build_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, SignatureSchemeId, build_handshake_key_commitment,
    build_handshake_key_commitment_view,
};

use crate::declaration::{
    BaseEip712SigningRequestViewOverrides, Eip155Caip10AccountIdConstructorParamsOverrides,
    WalletIdentifier, WalletInput, WalletOperationKind,
    WalletSessionBindingConstructorParamsOverrides, WalletSessionBindingViewOverrides,
    WalletSessionFormDescriptor, WalletSigningProtocol,
    WalletSigningRequestConstructorParamsOverrides, WalletSigningRequestFormDescriptor,
    WalletSigningRequestReceiptParams, WalletSigningRequestView,
    WalletStagePlanParamsConstructorParamsOverrides, arb_malformed_wallet_signing_request_for_form,
    build_base_eip712_signing_request_view, build_eip155_caip10_account_id,
    build_wallet_execution_context, build_wallet_session_binding,
    build_wallet_session_binding_view, build_wallet_signing_request,
    build_wallet_stage_plan_params,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
    WalletAccessScopeRefusal, WalletError, WalletFailedCapability, WalletRecoveryAction,
    WalletSecretIsolationRefusal,
};
use crate::port::{IWalletPort, WalletInvocationEnvelope, WalletPortParams, WalletPortPayload};

use super::interface::WalletSubstituteCallOutcome;
use super::mock::build_wallet_port_substitute;
use super::test_harness::{
    build_dual_chain_walletconnect_fixture, make_presence_ticket, poll_ready,
};

/// Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-INVOKE-ISOLATION-OR-ACCEPTANCE-REFUSED@v3
/// Contract: IWalletPort::invoke refuses forbidden custody secrets (IW-07) and unsupported Eip1193 Chain_PQ namespaces (BS32) ahead of decoding, recording ReceiptOrIsolationRefused and preserving presence_ticket by move.
/// Arrange: default Eip1193 substitute, one invocation carrying SecretFormDescriptor::RecipientEnvelopeSecret, and one invocation targeting a Chain_PQ WalletStagePlanParams, both carrying a PresenceConfirmationNonce ticket.
/// Act: invoke IWalletPort::invoke on both cases, recover tickets via into_unconsumed_presence_ticket, and read snapshot().
/// Assert: both equal exact whole expected WalletErrors at ReceiptAndIsolationGate with SecretIsolation and NamespaceOrProtocol details, intact tickets by move, and two ReceiptOrIsolationRefused records.
#[test]
fn invoke_refuses_forbidden_secret_isolation_and_bs32_acceptance_with_ticket_recovery() {
    // Arrange
    let sub = build_wallet_port_substitute(Default::default());
    let active_session = build_wallet_session_binding(Default::default());
    let inspect_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            ..Default::default()
        });
    let forbidden_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 32,
        }),
        ..Default::default()
    });
    let ticket_a = make_presence_ticket(b"TICKET-ISOLATION");
    let expected_ticket_a = make_presence_ticket(b"TICKET-ISOLATION");

    let wc_fixture = build_dual_chain_walletconnect_fixture();
    let ticket_b = make_presence_ticket(b"TICKET-BS32-NS!!");
    let expected_ticket_b = make_presence_ticket(b"TICKET-BS32-NS!!");

    // Act
    let iso_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: inspect_plan,
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: active_session,
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(ticket_a),
                session_auth_token: Some(forbidden_secret),
            }),
        },
    ))
    .expect_err("forbidden custody secret must be refused");

    let bs32_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: wc_fixture.pq_plan,
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: wc_fixture.pq_session,
                signing_request: Some(wc_fixture.pq_request),
                signer_key_commitment: None,
                pq_rotation_anchor: Some(wc_fixture.pq_anchor),
                presence_ticket: Some(ticket_b),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("Eip1193 must refuse Chain_PQ namespace per BS32");

    let snap = sub.snapshot().expect("snapshot");

    // Assert
    assert_eq!(
        iso_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                    material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                    custody_class: SecretCustodyClass::CustodyProtected,
                },
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-ISOLATION")),
        })
    );
    assert_eq!(
        iso_err.into_unconsumed_presence_ticket(),
        Some(expected_ticket_a)
    );

    assert_eq!(
        bs32_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::SelectConfiguredMember,
            detail: LiveWalletRefusalDetail::NamespaceOrProtocol {
                wallet_identifier: WalletIdentifier::Eip1193,
                namespace: Caip2ChainNamespace::ChainPq,
                protocol: WalletSigningProtocol::ChainPqCtSignIntent,
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-BS32-NS!!")),
        })
    );
    assert_eq!(
        bs32_err.into_unconsumed_presence_ticket(),
        Some(expected_ticket_b)
    );

    assert_eq!(snap.total_calls, 2);
    assert_eq!(snap.recorded_calls.len(), 2);
    assert!(snap.recorded_calls.iter().all(|call| call.outcome
        == WalletSubstituteCallOutcome::ReceiptOrIsolationRefused
        && call.had_presence_ticket
        && !call.presence_ticket_committed));
} // invoke_refuses_forbidden_secret_isolation_and_bs32_acceptance_with_ticket_recovery

/// Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-INVOKE-RECEIPT-DECODE-OR-CROSS-SLOT-REFUSED@v3
/// Contract: IWalletPort::invoke refuses malformed slot receipts, cross-slot contract scope violations, and mismatched HandshakeKeyCommitment signer commitments without consuming presence_ticket.
/// Arrange: default Eip1193 substitute and three requests: malformed WalletSigningRequest, signing request targeting an unallowed EVM contract, and HandshakeKeyCommitment disagreeing with session signer_key_commitment.
/// Act: invoke IWalletPort::invoke for all three cases and recover presence_ticket from each error.
/// Assert: malformed returns DeclarationValidation, unallowed contract returns AccessScope::TargetContract, mismatched commitment returns SignerAuthority, all recover intact presence_ticket, and snapshot records three ReceiptOrIsolationRefused outcomes.
#[test]
fn invoke_refuses_receipt_decode_and_cross_slot_violations_with_ticket_recovery() {
    // Arrange
    let sub = build_wallet_port_substitute(Default::default());
    let active_session = build_wallet_session_binding(Default::default());
    let sign_plan = build_wallet_stage_plan_params(Default::default());
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x21_u8; 32]),
    );
    let malformed_req = arb_malformed_wallet_signing_request_for_form(
        WalletSigningRequestFormDescriptor::BaseEip712,
    )
    .new_tree(&mut runner)
    .expect("malformed req tree")
    .current();
    let expected_malformed_req_err = malformed_req
        .decode_receipt(WalletSigningRequestReceiptParams {
            accepted_form: WalletSigningRequestFormDescriptor::BaseEip712,
        })
        .expect_err("malformed signing request must fail decode");

    let valid_req = build_wallet_signing_request(Default::default());
    let bad_contract_req =
        build_wallet_signing_request(WalletSigningRequestConstructorParamsOverrides {
            form_descriptor: Some(WalletSigningRequestFormDescriptor::BaseEip712),
            view: Some(WalletSigningRequestView::BaseEip712(
                build_base_eip712_signing_request_view(BaseEip712SigningRequestViewOverrides {
                    target_contract: Some([0xEE_u8; EVM_PRINCIPAL_ID_BYTES]),
                    ..Default::default()
                }),
            )),
        });
    let expected_bad_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0xEE_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });

    let mismatched_hc =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Secp256k1),
                    commitment: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });

    let t1 = make_presence_ticket(b"TICKET-MALFORMED");
    let e1 = make_presence_ticket(b"TICKET-MALFORMED");
    let t2 = make_presence_ticket(b"TICKET-BAD-SCOPE");
    let e2 = make_presence_ticket(b"TICKET-BAD-SCOPE");
    let t3 = make_presence_ticket(b"TICKET-BAD-HC!!!");
    let e3 = make_presence_ticket(b"TICKET-BAD-HC!!!");

    // Act
    let malformed_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: sign_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: active_session.clone(),
                signing_request: Some(malformed_req),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t1),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("malformed request must fail decode");

    let scope_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: sign_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: active_session.clone(),
                signing_request: Some(bad_contract_req),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t2),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("unallowed target contract must fail");

    let hc_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: sign_plan,
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: active_session,
                signing_request: Some(valid_req),
                signer_key_commitment: Some(mismatched_hc),
                pq_rotation_anchor: None,
                presence_ticket: Some(t3),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("mismatched handshake key commitment must fail");

    let snap = sub.snapshot().expect("snapshot");

    // Assert
    assert_eq!(
        malformed_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::DeclarationValidation {
                error: Box::new(expected_malformed_req_err),
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-MALFORMED")),
        })
    );
    assert_eq!(malformed_err.into_unconsumed_presence_ticket(), Some(e1));

    assert_eq!(
        scope_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::TargetContract {
                    target_contract: Box::new(expected_bad_contract),
                    expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-BAD-SCOPE")),
        })
    );
    assert_eq!(scope_err.into_unconsumed_presence_ticket(), Some(e2));

    assert_eq!(
        hc_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SignerAuthority {
                action_kind: IntentActionKind::Lock,
                actual_scheme: SignatureSchemeId::Secp256k1,
                pq_anchor_form: None,
                signer_commitment_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-BAD-HC!!!")),
        })
    );
    assert_eq!(hc_err.into_unconsumed_presence_ticket(), Some(e3));
    assert_eq!(snap.total_calls, 3);
    assert_eq!(snap.recorded_calls.len(), 3);
    assert!(
        snap.recorded_calls
            .iter()
            .all(|call| call.outcome == WalletSubstituteCallOutcome::ReceiptOrIsolationRefused)
    );
    assert_eq!(snap.chain_or_account_mismatch_count, 0);
} // invoke_refuses_receipt_decode_and_cross_slot_violations_with_ticket_recovery

/// Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-INVOKE-ACTIVE-SESSION-CHAIN-OR-ACCOUNT-MISMATCH@v3
/// Contract: live active_session chain/account mismatch increments chain_or_account_mismatch_count and returns ChainOrAccountMismatch (SwitchChainOrAccount), while same-account live signer commitment mismatch records ReceiptOrIsolationRefused without incrementing chain_or_account_mismatch_count and returns SignerAuthority.
/// Arrange: Eip1193 substitute first switched to chain eip155:10, then switched back to default chain/account with a rotated signer_key_commitment.
/// Act: invoke IWalletPort::invoke under both states with PresenceConfirmationNonce tickets and inspect snapshot().
/// Assert: first fails with ChainOrAccountMismatch + SwitchChainOrAccount + ChainOrAccountMismatched; second fails with SignerAuthority + CorrectRequestOrAccessScope + ReceiptOrIsolationRefused; chain_or_account_mismatch_count == 1; both tickets recover intact.
#[test]
fn invoke_distinguishes_live_chain_account_mismatch_from_signer_commitment_mismatch() {
    // Arrange
    let sub = build_wallet_port_substitute(Default::default());
    let default_session = build_wallet_session_binding(Default::default());
    let sign_plan = build_wallet_stage_plan_params(Default::default());
    let req = build_wallet_signing_request(Default::default());

    let other_chain = build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(10),
    });
    let other_account =
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(other_chain),
            address_bytes: Some([0xAB_u8; EVM_PRINCIPAL_ID_BYTES]),
        })
        .into_caip10_account_id();
    let other_chain_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
            view: Some(build_wallet_session_binding_view(
                WalletSessionBindingViewOverrides {
                    wallet_identifier: Some(WalletIdentifier::Eip1193),
                    active_chain_id: Some(other_account.chain_id().clone()),
                    active_account: Some(other_account.clone()),
                    ..Default::default()
                },
            )),
        });
    let rotated_key_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
            view: Some(build_wallet_session_binding_view(
                WalletSessionBindingViewOverrides {
                    signer_key_commitment: Some([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            )),
        });
    let t1 = make_presence_ticket(b"TICKET-CHAIN-MM!");
    let e1 = make_presence_ticket(b"TICKET-CHAIN-MM!");
    let t2 = make_presence_ticket(b"TICKET-KEY-MM!!!");
    let e2 = make_presence_ticket(b"TICKET-KEY-MM!!!");

    // Act
    sub.set_active_session(other_chain_session)
        .expect("set other chain session");
    let chain_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: sign_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: default_session.clone(),
                signing_request: Some(req.clone()),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t1),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("chain mismatch must fail");

    sub.set_active_session(rotated_key_session)
        .expect("set rotated key session");
    let key_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: sign_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: default_session,
                signing_request: Some(req),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t2),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("live signer key mismatch must fail");
    let snap = sub.snapshot().expect("snapshot");

    // Assert
    assert_eq!(
        chain_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::SwitchChainOrAccount,
            detail: LiveWalletRefusalDetail::ChainOrAccountMismatch {
                expected_chain_id: Box::new(sign_plan.target_chain_id().clone()),
                actual_chain_id: Box::new(other_account.chain_id().clone()),
                expected_account: Box::new(sign_plan.expected_signer_account().clone()),
                actual_account: Box::new(other_account),
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-CHAIN-MM!")),
        })
    );
    assert_eq!(chain_err.into_unconsumed_presence_ticket(), Some(e1));

    assert_eq!(
        key_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SignerAuthority {
                action_kind: IntentActionKind::Lock,
                actual_scheme: SignatureSchemeId::Secp256k1,
                pq_anchor_form: None,
                signer_commitment_form: None,
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-KEY-MM!!!")),
        })
    );
    assert_eq!(key_err.into_unconsumed_presence_ticket(), Some(e2));

    assert_eq!(snap.total_calls, 2);
    assert_eq!(snap.chain_or_account_mismatch_count, 1);
    assert_eq!(
        snap.recorded_calls[0].outcome,
        WalletSubstituteCallOutcome::ChainOrAccountMismatched
    );
    assert_eq!(
        snap.recorded_calls[1].outcome,
        WalletSubstituteCallOutcome::ReceiptOrIsolationRefused
    );
} // invoke_distinguishes_live_chain_account_mismatch_from_signer_commitment_mismatch
