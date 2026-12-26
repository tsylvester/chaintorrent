//! Unit tests covering pre-effect transport/deadline/poison faults, RPC response ceiling, user prompt rejection, and successful `InspectActiveSession` + `Chain_PQ` `ML-DSA-87` signing on [`super::WalletPortSubstitute`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitReceipt};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, IntentNonceConstructorParamsOverrides, SignedIntentFormDescriptor,
    SignedIntentReceiptParams, SignedIntentView, build_intent_nonce,
};
use protocol_products::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    AssembleSignedIntentParams, WalletDeclarationError, WalletIdentifier, WalletInput,
    WalletOperationKind, WalletSessionBindingReceiptParams, WalletSessionFormDescriptor,
    WalletSigningRequestFormDescriptor, WalletSigningRequestReceiptParams,
    WalletStagePlanParamsConstructorParamsOverrides, build_wallet_execution_context,
    build_wallet_session_binding, build_wallet_signing_request, build_wallet_stage_plan_params,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableMemberWalletErrorParams,
    RecoverableWalletDisposition, WalletError, WalletFailedCapability, WalletRecoveryAction,
};
use crate::port::{IWalletPort, WalletInvocationEnvelope, WalletPortParams, WalletPortPayload};

use super::interface::{
    WalletPortSubstitute, WalletSubstituteCallOutcome, WalletSubstituteResponseMode,
    WalletSubstituteTransportError, WalletSubstituteTransportFaultKind,
};
use super::mock::{
    WalletPortSubstituteConfigOverrides, build_wallet_port_substitute,
    build_wallet_port_substitute_config,
};
use super::test_harness::{
    build_dual_chain_walletconnect_fixture, make_presence_ticket, poll_ready,
};

/// Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-INVOKE-PRE-EFFECT-TRANSPORT-OR-DEADLINE-FAULT@v3
/// Contract: TransportUnavailable, SigningDeadlineExceeded, and a poisoned internal state lock raise PreEffectFailure with downcastable opaque WalletSubstituteTransportError and intact by-move presence_ticket recovery.
/// Arrange: substitute switched between TransportUnavailable and SigningDeadlineExceeded, plus a separate substitute with a poisoned mutex.
/// Act: invoke IWalletPort::invoke on all three, downcast opaque member source via downcast_member_source::<WalletSubstituteTransportError>, and recover presence_ticket.
/// Assert: all three return PreEffectFailure with InspectTransportOrReconcileKey, exact WalletSubstituteTransportError fields, intact presence tickets, and two pre_effect_fault_count increments on the healthy substitute.
#[test]
fn invoke_raises_pre_effect_transport_deadline_and_poison_faults_with_downcast_and_ticket_recovery()
{
    // Arrange
    let sub = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
        response_mode: Some(WalletSubstituteResponseMode::TransportUnavailable),
        ..Default::default()
    });
    let active_session = build_wallet_session_binding(Default::default());
    let sign_plan = build_wallet_stage_plan_params(Default::default());
    let req = build_wallet_signing_request(Default::default());
    let expected_deadline = sign_plan.call_bounds().signing_deadline_millis();

    let t1 = make_presence_ticket(b"TICKET-DISCONN!!");
    let e1 = make_presence_ticket(b"TICKET-DISCONN!!");
    let t2 = make_presence_ticket(b"TICKET-DEADLINE!");
    let e2 = make_presence_ticket(b"TICKET-DEADLINE!");
    let t3 = make_presence_ticket(b"TICKET-POISONED!");
    let e3 = make_presence_ticket(b"TICKET-POISONED!");

    // Act
    let disconn_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: sign_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: active_session.clone(),
                signing_request: Some(req.clone()),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t1),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("TransportUnavailable must fail");

    sub.set_response_mode(WalletSubstituteResponseMode::SigningDeadlineExceeded)
        .expect("mode switch");
    let deadline_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: sign_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: active_session.clone(),
                signing_request: Some(req.clone()),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t2),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("SigningDeadlineExceeded must fail");
    let snap = sub.snapshot().expect("snapshot");

    let poisoned = Arc::new(build_wallet_port_substitute(Default::default()));
    let p_clone = Arc::clone(&poisoned);
    let _ = std::thread::spawn(move || {
        let _guard = p_clone.state.lock().expect("acquire");
        panic!("poison lock");
    })
    .join();
    let poison_err = poll_ready(poisoned.invoke(
        WalletPortParams {
            plan_params: sign_plan,
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: active_session,
                signing_request: Some(req),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t3),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("poisoned lock must fail pre-effect");

    // Assert
    let expected_disconn_source = WalletSubstituteTransportError {
        member_id: WalletIdentifier::Eip1193,
        operation: WalletOperationKind::SignExplicitNonceIntent,
        fault: WalletSubstituteTransportFaultKind::ProviderDisconnected,
        deadline_millis: expected_deadline,
    };
    let expected_deadline_source = WalletSubstituteTransportError {
        member_id: WalletIdentifier::Eip1193,
        operation: WalletOperationKind::SignExplicitNonceIntent,
        fault: WalletSubstituteTransportFaultKind::PromptDeadlineElapsed,
        deadline_millis: expected_deadline,
    };
    assert_eq!(
        disconn_err,
        WalletError::from_recoverable_member_error(RecoverableMemberWalletErrorParams {
            disposition: RecoverableWalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: WalletIdentifier::Eip1193,
            recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
            source: expected_disconn_source,
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-DISCONN!!")),
        })
    );
    assert_eq!(
        disconn_err.downcast_member_source::<WalletSubstituteTransportError>(),
        Some(&expected_disconn_source)
    );
    assert_eq!(disconn_err.into_unconsumed_presence_ticket(), Some(e1));

    assert_eq!(
        deadline_err,
        WalletError::from_recoverable_member_error(RecoverableMemberWalletErrorParams {
            disposition: RecoverableWalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: WalletIdentifier::Eip1193,
            recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
            source: expected_deadline_source,
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-DEADLINE!")),
        })
    );
    assert_eq!(
        deadline_err.downcast_member_source::<WalletSubstituteTransportError>(),
        Some(&expected_deadline_source)
    );
    assert_eq!(deadline_err.into_unconsumed_presence_ticket(), Some(e2));

    assert_eq!(
        poison_err,
        WalletError::from_recoverable_member_error(RecoverableMemberWalletErrorParams {
            disposition: RecoverableWalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: WalletIdentifier::Eip1193,
            recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
            source: expected_disconn_source,
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-POISONED!")),
        })
    );
    assert_eq!(
        poison_err.downcast_member_source::<WalletSubstituteTransportError>(),
        Some(&expected_disconn_source)
    );
    assert_eq!(poison_err.into_unconsumed_presence_ticket(), Some(e3));
    assert_eq!(snap.total_calls, 2);
    assert_eq!(snap.pre_effect_fault_count, 2);
} // invoke_raises_pre_effect_transport_deadline_and_poison_faults_with_downcast_and_ticket_recovery

/// Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-INVOKE-RPC-RESPONSE-CEILING-EXCEEDED@v3, BRANCH-SUBSTITUTE-INVOKE-USER-PROMPT-REJECTED@v3
/// Contract: ExceedRpcResponseCeiling trips WalletCallBounds::admit_raw_rpc_response_bytes with PreEffectFailure and WalletRpcResponseExceedsCeiling, while RejectUserPrompt returns ValueRefusal with UserPromptRejected carrying intent_nonce on signing and None on inspection.
/// Arrange: substitute exercised under ExceedRpcResponseCeiling and then RejectUserPrompt for both InspectActiveSession and SignExplicitNonceIntent, each carrying a PresenceConfirmationNonce ticket.
/// Act: invoke all three calls, recover presence tickets, and read snapshot().
/// Assert: RPC ceiling yields PreEffectFailure + WalletRpcResponseExceedsCeiling, both user rejections yield RetryPromptOrSelectLocalCustody + UserPromptRejected (None vs Some(nonce)), all tickets recover intact, and counters match.
#[test]
fn invoke_handles_rpc_response_ceiling_and_user_prompt_rejection() {
    // Arrange
    let sub = build_wallet_port_substitute(WalletPortSubstituteConfigOverrides {
        response_mode: Some(WalletSubstituteResponseMode::ExceedRpcResponseCeiling),
        ..Default::default()
    });
    let active_session = build_wallet_session_binding(Default::default());
    let inspect_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            ..Default::default()
        });
    let sign_plan = build_wallet_stage_plan_params(Default::default());
    let req = build_wallet_signing_request(Default::default());
    let expected_nonce = req
        .decode_receipt(WalletSigningRequestReceiptParams {
            accepted_form: WalletSigningRequestFormDescriptor::BaseEip712,
        })
        .expect("decode req")
        .intent_nonce();

    let t1 = make_presence_ticket(b"TICKET-RPC-CAP!!");
    let e1 = make_presence_ticket(b"TICKET-RPC-CAP!!");
    let t2 = make_presence_ticket(b"TICKET-REJ-INSP!");
    let e2 = make_presence_ticket(b"TICKET-REJ-INSP!");
    let t3 = make_presence_ticket(b"TICKET-REJ-SIGN!");
    let e3 = make_presence_ticket(b"TICKET-REJ-SIGN!");

    // Act
    let rpc_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: sign_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: active_session.clone(),
                signing_request: Some(req.clone()),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t1),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("RPC ceiling exceeded must fail");

    sub.set_response_mode(WalletSubstituteResponseMode::RejectUserPrompt)
        .expect("switch to reject");
    let rej_inspect_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: inspect_plan,
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: active_session.clone(),
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t2),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("reject inspect must fail");

    let rej_sign_err = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: sign_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: active_session,
                signing_request: Some(req),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(t3),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("reject sign must fail");
    let snap = sub.snapshot().expect("snapshot");
    let max_rpc_bytes = sign_plan.call_bounds().max_rpc_response_bytes();
    let oversized_bytes = usize::try_from(max_rpc_bytes).expect("fits usize") + 1;

    // Assert
    assert_eq!(
        rpc_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
            detail: LiveWalletRefusalDetail::DeclarationValidation {
                error: Box::new(WalletDeclarationError::WalletRpcResponseExceedsCeiling {
                    ceiling_bytes: max_rpc_bytes,
                    actual_bytes: oversized_bytes,
                }),
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-RPC-CAP!!")),
        })
    );
    assert_eq!(rpc_err.into_unconsumed_presence_ticket(), Some(e1));

    assert_eq!(
        rej_inspect_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ActiveSessionInspection,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
            detail: LiveWalletRefusalDetail::UserPromptRejected {
                operation: WalletOperationKind::InspectActiveSession,
                target_chain_id: Box::new(sign_plan.target_chain_id().clone()),
                signer_account: Box::new(sign_plan.expected_signer_account().clone()),
                intent_nonce: None,
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-REJ-INSP!")),
        })
    );
    assert_eq!(rej_inspect_err.into_unconsumed_presence_ticket(), Some(e2));

    assert_eq!(
        rej_sign_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
            detail: LiveWalletRefusalDetail::UserPromptRejected {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                target_chain_id: Box::new(sign_plan.target_chain_id().clone()),
                signer_account: Box::new(sign_plan.expected_signer_account().clone()),
                intent_nonce: Some(expected_nonce),
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(b"TICKET-REJ-SIGN!")),
        })
    );
    assert_eq!(rej_sign_err.into_unconsumed_presence_ticket(), Some(e3));
    assert_eq!(snap.total_calls, 3);
    assert_eq!(snap.pre_effect_fault_count, 1);
    assert_eq!(snap.rejected_prompt_count, 2);
} // invoke_handles_rpc_response_ceiling_and_user_prompt_rejection

/// Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-INVOKE-INSPECT-ACTIVE-SESSION-SUCCESS@v3, BRANCH-SUBSTITUTE-INVOKE-SIGN-EXPLICIT-NONCE-INTENT-SUCCESS@v3
/// Contract: WalletPortSubstitute serves InspectActiveSession and deterministic non-zero SignExplicitNonceIntent on Chain_PQ ct_signIntent (4,627-byte ML-DSA-87 over 64-byte principals per BS32), preserving unsigned intent frames unchanged, committing presence tickets via OutputEmission, and recording signed nonces by account.
/// Arrange: dual-chain WalletConnect substitute connected to Chain_PQ active_session, one InspectActiveSession call, and two identical SignExplicitNonceIntent calls carrying PresenceConfirmationNonce tickets.
/// Act: invoke inspection and both signing calls, decode emitted SignedIntentProducts, compare encode_unsigned_frame and deterministic signatures, and read snapshot().
/// Assert: inspection emits signed_intent: None; both signing calls emit identical non-zero 4,627-byte PqNativeMlDsa87 signatures, byte-identical unsigned frames, OutputEmission commit receipts, and exact snapshot counters and signed_nonces_by_account.
#[test]
fn invoke_succeeds_for_inspect_and_chain_pq_ml_dsa_87_deterministic_signing() {
    // Arrange
    let wc = build_dual_chain_walletconnect_fixture();
    let sub = WalletPortSubstitute::try_new(build_wallet_port_substitute_config(
        WalletPortSubstituteConfigOverrides {
            declaration: Some(wc.declaration),
            active_session: Some(wc.pq_session.clone()),
            signature_seed: Some([0x6D_u8; 32]),
            ..Default::default()
        },
    ))
    .expect("valid chainpq substitute");
    let inspect_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            target_chain_id: Some(wc.pq_plan.target_chain_id().clone()),
            expected_signing_protocol: Some(wc.pq_plan.expected_signing_protocol()),
            expected_session_form: Some(wc.pq_plan.expected_session_form()),
            expected_signing_request_form: Some(None),
            expected_signer_account: Some(wc.pq_plan.expected_signer_account().clone()),
            allowed_target_contracts: Some(wc.pq_plan.allowed_target_contracts().clone()),
            allowed_actions: Some(wc.pq_plan.allowed_actions().clone()),
            allowed_signing_schemes: Some(wc.pq_plan.allowed_signing_schemes().clone()),
            pq_anchor_requirement: Some(wc.pq_plan.pq_anchor_requirement()),
            presence_ticket_policy: Some(wc.pq_plan.presence_ticket_policy()),
            session_auth_policy: Some(wc.pq_plan.session_auth_policy()),
            call_bounds: Some(wc.pq_plan.call_bounds()),
        });
    let ticket_inspect = make_presence_ticket(b"PQ-INSPECT-16!!!");
    let ticket_sign_1 = make_presence_ticket(b"PQ-SIGN-ONE-16!!");
    let ticket_sign_2 = make_presence_ticket(b"PQ-SIGN-TWO-16!!");
    let expected_ticket_form = ticket_sign_1.form_descriptor();

    let req_view = wc
        .pq_request
        .decode_receipt(WalletSigningRequestReceiptParams {
            accepted_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
        })
        .expect("decode pq request");
    let reference_signed = req_view
        .assemble_signed_intent(AssembleSignedIntentParams {
            signature_bytes: vec![0xA5_u8; ML_DSA_87_SIGNATURE_BYTES],
        })
        .expect("reference signed intent");
    let reference_frame = reference_signed
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        })
        .expect("decode reference")
        .encode_unsigned_frame()
        .expect("reference frame");

    // Act
    let inspect_out = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: inspect_plan,
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: wc.pq_session.clone(),
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: Some(wc.pq_anchor.clone()),
                presence_ticket: Some(ticket_inspect),
                session_auth_token: None,
            }),
        },
    ))
    .expect("Chain_PQ inspect must succeed");

    let sign_out_1 = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: wc.pq_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: wc.pq_session.clone(),
                signing_request: Some(wc.pq_request.clone()),
                signer_key_commitment: None,
                pq_rotation_anchor: Some(wc.pq_anchor.clone()),
                presence_ticket: Some(ticket_sign_1),
                session_auth_token: None,
            }),
        },
    ))
    .expect("first Chain_PQ sign must succeed");

    let sign_out_2 = poll_ready(sub.invoke(
        WalletPortParams {
            plan_params: wc.pq_plan.clone(),
        },
        WalletPortPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: wc.pq_session.clone(),
                signing_request: Some(wc.pq_request),
                signer_key_commitment: None,
                pq_rotation_anchor: Some(wc.pq_anchor),
                presence_ticket: Some(ticket_sign_2),
                session_auth_token: None,
            }),
        },
    ))
    .expect("second Chain_PQ sign must succeed");

    let snap = sub.snapshot().expect("snapshot");
    let SignedIntentView::PqNativeMlDsa87(view_1) = sign_out_1
        .signed_intent
        .expect("signed intent 1")
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        })
        .expect("decode signed 1")
    else {
        panic!("expected PqNativeMlDsa87");
    };
    let SignedIntentView::PqNativeMlDsa87(view_2) = sign_out_2
        .signed_intent
        .expect("signed intent 2")
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        })
        .expect("decode signed 2")
    else {
        panic!("expected PqNativeMlDsa87");
    };
    let emitted_frame = SignedIntentView::PqNativeMlDsa87(view_1.clone())
        .encode_unsigned_frame()
        .expect("emitted frame");
    let pq_session_view = wc
        .pq_session
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        })
        .expect("decode pq session");
    let expected_nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
        counter: Some(7),
    });

    // Assert
    assert_eq!(
        inspect_out.operation,
        WalletOperationKind::InspectActiveSession
    );
    assert!(inspect_out.signed_intent.is_none());
    assert_eq!(
        inspect_out.presence_commit_receipt,
        Some(SingleUseCommitReceipt {
            form_descriptor: expected_ticket_form,
            commit_mode: SingleUseCommitMode::OutputEmission,
        })
    );
    assert_eq!(view_1.signature_bytes.len(), ML_DSA_87_SIGNATURE_BYTES);
    assert!(view_1.signature_bytes.iter().any(|&b| b != 0));
    assert_eq!(view_1.signature_bytes, view_2.signature_bytes);
    assert_eq!(emitted_frame, reference_frame);
    assert_eq!(view_1.signer_scheme, SignatureSchemeId::MlDsa87);
    let expected_commit = Some(SingleUseCommitReceipt {
        form_descriptor: expected_ticket_form,
        commit_mode: SingleUseCommitMode::OutputEmission,
    });
    assert_eq!(sign_out_1.presence_commit_receipt, expected_commit);
    assert_eq!(sign_out_2.presence_commit_receipt, expected_commit);
    assert_eq!(snap.total_calls, 3);
    assert_eq!(snap.inspected_session_count, 1);
    assert_eq!(snap.signed_intent_count, 2);
    assert_eq!(snap.committed_presence_ticket_count, 3);
    assert_eq!(
        snap.signed_nonces_by_account
            .get(&pq_session_view.active_account),
        Some(&BTreeSet::from([expected_nonce]))
    );
    assert_eq!(
        snap.recorded_calls[0].outcome,
        WalletSubstituteCallOutcome::SessionInspected
    );
    assert_eq!(
        snap.recorded_calls[1].outcome,
        WalletSubstituteCallOutcome::IntentSigned
    );
    assert_eq!(
        snap.recorded_calls[1].action_kind,
        Some(IntentActionKind::RotatePqKeyCommitment)
    );
    assert_eq!(snap.recorded_calls[1].intent_nonce, Some(expected_nonce));
    assert_eq!(
        snap.recorded_calls[1].execution_key.scope_kind(),
        IdempotencyScopeKind::StageExecution
    );
} // invoke_succeeds_for_inspect_and_chain_pq_ml_dsa_87_deterministic_signing
