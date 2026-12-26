//! Unit tests covering port error propagation, post-port output conformance refusal, and successful execution branches of [`super::call_wallet`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitReceipt};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, SignedIntentFormDescriptor, SignedIntentReceiptParams, SignedIntentView,
};
use protocol_products::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId, build_pq_key_commitment,
};

use crate::declaration::{
    WalletDeclarationError, WalletIdentifier, WalletInput, WalletOperationKind, WalletOutputSlot,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
    WalletSessionBindingConstructorParamsOverrides, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletStagePlanParams, WalletStagePlanParamsConstructorParams,
    build_wallet_execution_context, build_wallet_session_binding,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableMemberWalletErrorParams,
    RecoverableWalletDisposition, SampleWalletMemberError, WalletError, WalletFailedCapability,
    WalletRecoveryAction, WalletRefusedSlot, WalletSecretIsolationRefusal,
};
use crate::port::WalletInvocationEnvelope;

use super::call_wallet;
use super::interface::{WalletCallParams, WalletCallPayload};
use super::test_fixtures::{
    canonical_eip1193_declaration, canonical_walletconnect_chain_pq_declaration,
    corrupt_signed_intent_for_form, plan_for_chain_pq_sign, signing_request_for_base,
    signing_request_for_chain_pq, single_member_deps,
};
use super::test_harness::{TestPortBehavior, make_presence_ticket, poll_ready};

fn base_inspect_plan(
    declaration: &crate::declaration::WalletMemberDeclaration,
) -> WalletStagePlanParams {
    WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation: WalletOperationKind::InspectActiveSession,
        target_chain_id: declaration
            .access_scope()
            .allowed_chains()
            .iter()
            .next()
            .expect("chain")
            .clone(),
        expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
        expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
        expected_signing_request_form: None,
        expected_signer_account: declaration
            .access_scope()
            .allowed_accounts()
            .iter()
            .next()
            .expect("account")
            .clone(),
        allowed_target_contracts: declaration.access_scope().allowed_contracts().clone(),
        allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
        allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
        pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
        presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
        session_auth_policy: declaration.session_auth_policy(),
        call_bounds: declaration.call_bounds(),
    })
    .expect("valid base inspect plan")
}

fn base_sign_plan(
    declaration: &crate::declaration::WalletMemberDeclaration,
) -> WalletStagePlanParams {
    WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation: WalletOperationKind::SignExplicitNonceIntent,
        target_chain_id: declaration
            .access_scope()
            .allowed_chains()
            .iter()
            .next()
            .expect("chain")
            .clone(),
        expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
        expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
        expected_signing_request_form: Some(
            crate::declaration::WalletSigningRequestFormDescriptor::BaseEip712,
        ),
        expected_signer_account: declaration
            .access_scope()
            .allowed_accounts()
            .iter()
            .next()
            .expect("account")
            .clone(),
        allowed_target_contracts: declaration.access_scope().allowed_contracts().clone(),
        allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
        allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
        pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
        presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
        session_auth_policy: declaration.session_auth_policy(),
        call_bounds: declaration.call_bounds(),
    })
    .expect("valid base sign plan")
}

/// Covers: IW-07@v4, BS32@v4, BRANCH-PORT-INVOKE-ERROR-PROPAGATED@v3
/// Contract: call_wallet surfaces WalletError from IWalletPort::invoke completely unchanged, preserving opaque MemberSource downcasting, refusal details, and unconsumed SingleUseWrapper recovery.
/// Arrange: Eip1193 member ports configured to return an opaque SampleWalletMemberError and a live UserPromptRejected refusal, both carrying an inbound PresenceConfirmationNonce ticket.
/// Act: invoke call_wallet against both ports, inspect metadata, downcast MemberSource, and extract unconsumed_presence_ticket.
/// Assert: opaque SampleWalletMemberError downcasts intact with exact code, live refusal equals expected WalletError, and both return the exact presence ticket by move.
#[test]
fn call_wallet_propagates_port_errors_and_opaque_member_source_intact() {
    // Arrange
    let decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let plan = base_sign_plan(&decl);
    let opaque_deps = single_member_deps(
        decl.clone(),
        TestPortBehavior::PropagateOpaqueMemberError {
            diagnostic_code: 4_201,
        },
    );
    let live_deps = single_member_deps(
        decl,
        TestPortBehavior::PropagateLiveRefusal {
            disposition: RecoverableWalletDisposition::ValueRefusal,
        },
    );
    let ticket_bytes = b"PORT_ERR_TICKET!";
    let make_payload = || WalletCallPayload {
        execution_context: build_wallet_execution_context(Default::default()),
        envelope: WalletInvocationEnvelope::Fresh(WalletInput {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            session_binding: build_wallet_session_binding(Default::default()),
            signing_request: Some(signing_request_for_base(11)),
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket: Some(make_presence_ticket(ticket_bytes)),
            session_auth_token: None,
        }),
    };

    // Act
    let opaque_err = poll_ready(call_wallet(
        &opaque_deps,
        WalletCallParams {
            identifier: WalletIdentifier::Eip1193,
            plan_params: plan.clone(),
        },
        make_payload(),
    ))
    .expect_err("opaque member error must propagate");
    let live_err = poll_ready(call_wallet(
        &live_deps,
        WalletCallParams {
            identifier: WalletIdentifier::Eip1193,
            plan_params: plan.clone(),
        },
        make_payload(),
    ))
    .expect_err("live port refusal must propagate");

    // Assert
    assert_eq!(
        opaque_err,
        WalletError::from_recoverable_member_error(RecoverableMemberWalletErrorParams {
            disposition: RecoverableWalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: WalletIdentifier::Eip1193,
            recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
            source: SampleWalletMemberError {
                member_id: WalletIdentifier::Eip1193,
                diagnostic_code: 4_201,
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(ticket_bytes)),
        })
    );
    assert_eq!(
        opaque_err.downcast_member_source::<SampleWalletMemberError>(),
        Some(&SampleWalletMemberError {
            member_id: WalletIdentifier::Eip1193,
            diagnostic_code: 4_201,
        })
    );
    assert_eq!(
        opaque_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(ticket_bytes))
    );

    assert_eq!(
        live_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
            detail: LiveWalletRefusalDetail::UserPromptRejected {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                target_chain_id: Box::new(plan.target_chain_id().clone()),
                signer_account: Box::new(plan.expected_signer_account().clone()),
                intent_nonce: None,
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(ticket_bytes)),
        })
    );
    assert_eq!(
        live_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(ticket_bytes))
    );
} // call_wallet_propagates_port_errors_and_opaque_member_source_intact

/// Covers: IW-07@v4, BS32@v4, BRANCH-POST-PORT-OUTPUT-CONFORMANCE-REFUSED@v3
/// Contract: call_wallet refuses non-conformant port outputs fail-closed across operation mismatch, session form mismatch, corrupt session receipt, unexpected/missing/wrong-form/corrupt signed_intent, and commit-receipt mismatch with unconsumed_presence_ticket == None and InspectTransportOrReconcileKey.
/// Arrange: ten faulty TestWalletPort configurations covering every post-port conformance failure mode across InspectActiveSession and SignExplicitNonceIntent.
/// Act: invoke call_wallet against each faulty port.
/// Assert: every case returns ValueRefusal, WalletFailedCapability::for_operation, InspectTransportOrReconcileKey, unconsumed_presence_ticket == None, and exact expected LiveWalletRefusalDetail.
#[test]
fn call_wallet_refuses_every_non_conformant_port_output_fail_closed() {
    // Arrange
    let decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let inspect_plan = base_inspect_plan(&decl);
    let sign_plan = base_sign_plan(&decl);
    let ticket_bytes = b"OUTPUT_CONFORM!!";
    let ticket_form = make_presence_ticket(ticket_bytes).form_descriptor();
    let expected_corrupt_intent_err =
        corrupt_signed_intent_for_form(SignedIntentFormDescriptor::EvmEip712)
            .decode_receipt(SignedIntentReceiptParams {
                accepted_form: SignedIntentFormDescriptor::EvmEip712,
            })
            .expect_err("deterministic corrupt signed intent must fail decode_receipt");

    let run_inspect = |behavior: TestPortBehavior, with_ticket: bool| {
        let deps = single_member_deps(decl.clone(), behavior);
        poll_ready(call_wallet(
            &deps,
            WalletCallParams {
                identifier: WalletIdentifier::Eip1193,
                plan_params: inspect_plan.clone(),
            },
            WalletCallPayload {
                execution_context: build_wallet_execution_context(Default::default()),
                envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                    operation: WalletOperationKind::InspectActiveSession,
                    session_binding: build_wallet_session_binding(Default::default()),
                    signing_request: None,
                    signer_key_commitment: None,
                    pq_rotation_anchor: None,
                    presence_ticket: with_ticket.then(|| make_presence_ticket(ticket_bytes)),
                    session_auth_token: None,
                }),
            },
        ))
        .expect_err("non-conformant inspect output must be refused")
    };
    let run_sign = |behavior: TestPortBehavior, with_ticket: bool| {
        let deps = single_member_deps(decl.clone(), behavior);
        poll_ready(call_wallet(
            &deps,
            WalletCallParams {
                identifier: WalletIdentifier::Eip1193,
                plan_params: sign_plan.clone(),
            },
            WalletCallPayload {
                execution_context: build_wallet_execution_context(Default::default()),
                envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                    operation: WalletOperationKind::SignExplicitNonceIntent,
                    session_binding: build_wallet_session_binding(Default::default()),
                    signing_request: Some(signing_request_for_base(20)),
                    signer_key_commitment: None,
                    pq_rotation_anchor: None,
                    presence_ticket: with_ticket.then(|| make_presence_ticket(ticket_bytes)),
                    session_auth_token: None,
                }),
            },
        ))
        .expect_err("non-conformant sign output must be refused")
    };

    // Act
    let wrong_op = run_inspect(TestPortBehavior::EmitWrongOperation, false);
    let wrong_sess_form = run_inspect(TestPortBehavior::EmitWrongSessionForm, false);
    let corrupt_sess = run_inspect(TestPortBehavior::EmitCorruptSessionReceipt, false);
    let unexpected_intent =
        run_inspect(TestPortBehavior::EmitUnexpectedSignedIntentOnInspect, false);
    let missing_intent = run_sign(TestPortBehavior::EmitMissingSignedIntentOnSign, false);
    let wrong_intent_form = run_sign(TestPortBehavior::EmitWrongSignedIntentForm, false);
    let corrupt_intent = run_sign(TestPortBehavior::EmitCorruptSignedIntentReceipt, false);
    let wrong_receipt = run_inspect(TestPortBehavior::EmitWrongPresenceCommitReceipt, true);
    let missing_receipt = run_inspect(TestPortBehavior::EmitMissingPresenceCommitReceipt, true);
    let unexpected_receipt =
        run_inspect(TestPortBehavior::EmitUnexpectedPresenceCommitReceipt, false);

    // Assert
    let expected_post_err = |op: WalletOperationKind, detail: LiveWalletRefusalDetail| {
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::for_operation(op),
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
            detail,
            unconsumed_presence_ticket: None,
        })
    };
    assert_eq!(
        wrong_op,
        expected_post_err(
            WalletOperationKind::InspectActiveSession,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Operation {
                    received: WalletOperationKind::SignExplicitNonceIntent,
                },
            },
        )
    );
    assert_eq!(
        wrong_sess_form,
        expected_post_err(
            WalletOperationKind::InspectActiveSession,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Output {
                    slot: WalletOutputSlot::VerifiedSessionBinding,
                },
            },
        )
    );
    assert_eq!(
        corrupt_sess,
        expected_post_err(
            WalletOperationKind::InspectActiveSession,
            LiveWalletRefusalDetail::DeclarationValidation {
                error: Box::new(WalletDeclarationError::UnsupportedEncodingVersion {
                    wire_code: 0
                }),
            },
        )
    );
    assert_eq!(
        corrupt_sess.recovery_action(),
        WalletRecoveryAction::InspectTransportOrReconcileKey
    );
    assert!(corrupt_sess.unconsumed_presence_ticket().is_none());

    assert_eq!(
        unexpected_intent,
        expected_post_err(
            WalletOperationKind::InspectActiveSession,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Output {
                    slot: WalletOutputSlot::SignedIntent,
                },
            },
        )
    );
    assert_eq!(
        missing_intent,
        expected_post_err(
            WalletOperationKind::SignExplicitNonceIntent,
            LiveWalletRefusalDetail::EmittedSignedIntentForm {
                expected_form: SignedIntentFormDescriptor::EvmEip712,
                actual_form: None,
            },
        )
    );
    assert_eq!(
        wrong_intent_form,
        expected_post_err(
            WalletOperationKind::SignExplicitNonceIntent,
            LiveWalletRefusalDetail::EmittedSignedIntentForm {
                expected_form: SignedIntentFormDescriptor::EvmEip712,
                actual_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            },
        )
    );
    assert_eq!(
        corrupt_intent,
        expected_post_err(
            WalletOperationKind::SignExplicitNonceIntent,
            LiveWalletRefusalDetail::DeclarationValidation {
                error: Box::new(WalletDeclarationError::IntentAndVoucherForms(
                    expected_corrupt_intent_err,
                )),
            },
        )
    );
    assert_eq!(
        corrupt_intent.recovery_action(),
        WalletRecoveryAction::InspectTransportOrReconcileKey
    );
    assert!(corrupt_intent.unconsumed_presence_ticket().is_none());
    assert_eq!(
        wrong_receipt,
        expected_post_err(
            WalletOperationKind::InspectActiveSession,
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                    actual_form: Some(ticket_form),
                },
            },
        )
    );
    assert_eq!(
        missing_receipt,
        expected_post_err(
            WalletOperationKind::InspectActiveSession,
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                    actual_form: None,
                },
            },
        )
    );
    assert_eq!(
        unexpected_receipt,
        expected_post_err(
            WalletOperationKind::InspectActiveSession,
            LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                    actual_form: Some(ticket_form),
                },
            },
        )
    );
} // call_wallet_refuses_every_non_conformant_port_output_fail_closed

/// Covers: IW-07@v4, BS32@v4, BRANCH-CALL-SUCCESS@v3
/// Contract: call_wallet succeeds across Base Eip1193 InspectActiveSession and Chain_PQ WalletConnect SignExplicitNonceIntent (BS32 ML-DSA-87), verifying output forms, receipts, OutputEmission presence commit receipts, and leaving SignedIntentProduct unconsumed for downstream submission-port.
/// Arrange: conformant Eip1193 Base member (InspectActiveSession) and conformant WalletConnect Chain_PQ member (SignExplicitNonceIntent with RotationGuardedMlDsa87 PQ anchor and MandatoryConfirmation presence ticket).
/// Act: invoke call_wallet for both calls and borrow-decode the emitted SignedIntentProduct.
/// Assert: InspectActiveSession returns signed_intent == None and presence_commit_receipt == None; Chain_PQ SignExplicitNonceIntent returns unconsumed 4,627-byte ML-DSA-87 PqNativeMlDsa87 SignedIntentProduct and matching OutputEmission receipt.
#[test]
fn call_wallet_succeeds_across_base_inspect_and_chain_pq_ml_dsa_87_sign() {
    // Arrange
    let base_decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let base_deps = single_member_deps(base_decl.clone(), TestPortBehavior::Conformant);
    let inspect_plan = base_inspect_plan(&base_decl);

    let pq_decl = canonical_walletconnect_chain_pq_declaration(
        WalletSessionAuthPolicy::NoTransportAuthSecret,
    );
    let pq_deps = single_member_deps(pq_decl.clone(), TestPortBehavior::Conformant);
    let pq_plan =
        plan_for_chain_pq_sign(&pq_decl, WalletPresenceTicketPolicy::MandatoryConfirmation);
    let pq_session = build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
        form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
        view: None,
    });
    let pq_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        view: None,
    });
    let ticket_bytes = b"CHAIN_PQ_TICKET!";
    let expected_ticket_form = make_presence_ticket(ticket_bytes).form_descriptor();

    // Act
    let inspect_output = poll_ready(call_wallet(
        &base_deps,
        WalletCallParams {
            identifier: WalletIdentifier::Eip1193,
            plan_params: inspect_plan,
        },
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: build_wallet_session_binding(Default::default()),
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: None,
                session_auth_token: None,
            }),
        },
    ))
    .expect("Base inspect call must succeed");

    let pq_output = poll_ready(call_wallet(
        &pq_deps,
        WalletCallParams {
            identifier: WalletIdentifier::WalletConnect,
            plan_params: pq_plan,
        },
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: pq_session,
                signing_request: Some(signing_request_for_chain_pq(42)),
                signer_key_commitment: None,
                pq_rotation_anchor: Some(pq_anchor),
                presence_ticket: Some(make_presence_ticket(ticket_bytes)),
                session_auth_token: None,
            }),
        },
    ))
    .expect("Chain_PQ sign call must succeed");

    // Assert
    assert_eq!(
        inspect_output.operation,
        WalletOperationKind::InspectActiveSession
    );
    assert!(inspect_output.signed_intent.is_none());
    assert!(inspect_output.presence_commit_receipt.is_none());

    assert_eq!(
        pq_output.operation,
        WalletOperationKind::SignExplicitNonceIntent
    );
    assert_eq!(
        pq_output.presence_commit_receipt,
        Some(SingleUseCommitReceipt {
            form_descriptor: expected_ticket_form,
            commit_mode: SingleUseCommitMode::OutputEmission,
        })
    );
    let signed_intent = pq_output
        .signed_intent
        .expect("Chain_PQ sign must emit unconsumed SignedIntentProduct");
    assert_eq!(
        signed_intent.form_descriptor(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    let decoded = signed_intent
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        })
        .expect("emitted SignedIntentProduct remains unconsumed and decodable");
    match decoded {
        SignedIntentView::PqNativeMlDsa87(view) => {
            assert_eq!(view.chain_id, 512_001);
            assert_eq!(view.intent_nonce.counter(), 42);
            assert_eq!(view.signer_scheme, SignatureSchemeId::MlDsa87);
            assert_eq!(view.signature_bytes.len(), ML_DSA_87_SIGNATURE_BYTES);
        }
        SignedIntentView::EvmEip712(_) => panic!("expected PqNativeMlDsa87 signed intent view"),
    }
} // call_wallet_succeeds_across_base_inspect_and_chain_pq_ml_dsa_87_sign
