//! Unit tests covering stateful `active_session` pinning across [`super::run_wallet_producer_contract`] and [`super::run_wallet_consumer_contract`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams, SignatureSchemeId,
};

use crate::declaration::{
    WalletIdentifier, WalletInput, WalletOperationKind, WalletPqAnchorRequirement,
    WalletSessionAuthPolicy, WalletSessionBindingReceiptParams, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequestFormDescriptor, WalletSigningRequestReceiptParams,
    WalletSigningRequestView,
};
use crate::error::{WalletDisposition, WalletRefusalDetail};
use crate::port::WalletInvocationEnvelope;

use super::call_wallet;
use super::contract_active_session::validate_active_session;
use super::contract_consumer_admitted::{
    build_admitted_boundary_cases, build_unaccepted_descriptor_cases,
};
use super::contract_consumer_bounds::build_outside_declared_bounds_cases;
use super::contract_consumer_malformed::build_malformed_case_for_index;
use super::contract_fixtures::materialize_ticket_fixture;
use super::contract_producer_cases::build_seeded_producer_case;
use super::interface::{WalletCallParams, WalletCallPayload};
use super::interface_contract::{
    WalletConsumerContractError, WalletConsumerSample, WalletProducerContractError,
};
use super::test_contract_active_session::{
    account_on_chain, build_session_for, declaration_with_custom_scope_and_forms, pinned_deps,
    run_cons, run_prod,
};
use super::test_fixtures::{
    canonical_eip1193_declaration, canonical_walletconnect_dual_chain_declaration,
};
use super::test_harness::poll_ready;

/// Covers: IW-07@v4, BS32@v4, BRANCH-PRODUCER-CONTRACT-PASS@v2
/// Contract: When active_session is Some, run_wallet_producer_contract pins session_binding, plan_params (form, chain, account, singleton scheme, scheme-compatible allowed_actions, width-matched allowed_target_contracts), WalletSigningRequest, and optional HandshakeKeyCommitment to active_session, omitting HandshakeKeyCommitment when no accepted commitment form admits active_view.signer_scheme.
/// Arrange: dual-chain WalletConnect pinned to Base (Secp256k1) and to Chain_PQ (MlDsa87) on stateful pinned TestWalletPort handles, plus an Eip1193 declaration accepting only PostQuantumOrHybridHandshake commitment forms.
/// Act: run run_wallet_producer_contract with Some(active_session) and None on the pinned port, and inspect build_seeded_producer_case outputs across all three pinned declarations.
/// Assert: pinned Some(active_session) runs pass while None fails on the pinned port; seeded plans and requests match active_view exactly; and HandshakeKeyCommitment is constructed with active_view when admitted and omitted when unadmitted.
#[test]
fn producer_contract_pins_active_session_and_optional_handshake_commitment() {
    // Arrange
    let dual_decl = canonical_walletconnect_dual_chain_declaration();
    let base_acct = account_on_chain(&dual_decl, 8_453);
    let pq_acct = account_on_chain(&dual_decl, 512_001);
    let base_session = build_session_for(
        WalletSessionFormDescriptor::WalletConnectBaseEip712,
        base_acct.clone(),
        SignatureSchemeId::Secp256k1,
        0x3B_u8,
    );
    let pq_session = build_session_for(
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        pq_acct,
        SignatureSchemeId::MlDsa87,
        0x7D_u8,
    );
    let (base_deps, _) = pinned_deps(dual_decl.clone(), base_session.clone());
    let (pq_deps, _) = pinned_deps(dual_decl.clone(), pq_session.clone());

    let eip_template =
        canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let eip_no_hc_decl = declaration_with_custom_scope_and_forms(
        &eip_template,
        eip_template.access_scope().clone(),
        BTreeSet::from([HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake]),
        eip_template.accepted_pq_anchor_forms().clone(),
        eip_template.supported_signing_schemes().clone(),
    );
    let eip_session = build_session_for(
        WalletSessionFormDescriptor::Eip1193BaseEip712,
        account_on_chain(&eip_no_hc_decl, 8_453),
        SignatureSchemeId::Secp256k1,
        0x4A_u8,
    );
    let (eip_no_hc_deps, _) = pinned_deps(eip_no_hc_decl.clone(), eip_session.clone());

    // Act
    let base_pinned_ok = run_prod(
        base_deps.clone(),
        WalletIdentifier::WalletConnect,
        2,
        0x21,
        Some(base_session.clone()),
    );
    let unpinned_on_pinned_port =
        run_prod(base_deps, WalletIdentifier::WalletConnect, 1, 0x21, None);
    let pq_pinned_ok = run_prod(
        pq_deps,
        WalletIdentifier::WalletConnect,
        2,
        0x22,
        Some(pq_session.clone()),
    );
    let eip_no_hc_ok = run_prod(
        eip_no_hc_deps,
        WalletIdentifier::Eip1193,
        2,
        0x23,
        Some(eip_session.clone()),
    );

    let pinned_base = validate_active_session(
        &dual_decl,
        WalletIdentifier::WalletConnect,
        base_session.clone(),
    )
    .expect("base active session validates");
    let base_case_odd = build_seeded_producer_case(
        &dual_decl,
        WalletSessionFormDescriptor::WalletConnectBaseEip712,
        Some(&pinned_base),
        WalletOperationKind::SignExplicitNonceIntent,
        [0x21_u8; 32],
        1,
    )
    .expect("pinned base odd case builds");
    let pinned_pq = validate_active_session(
        &dual_decl,
        WalletIdentifier::WalletConnect,
        pq_session.clone(),
    )
    .expect("pq active session validates");
    let pq_case_odd = build_seeded_producer_case(
        &dual_decl,
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        Some(&pinned_pq),
        WalletOperationKind::SignExplicitNonceIntent,
        [0x22_u8; 32],
        1,
    )
    .expect("pinned pq odd case builds");
    let pinned_eip =
        validate_active_session(&eip_no_hc_decl, WalletIdentifier::Eip1193, eip_session)
            .expect("eip active session validates");
    let eip_case_odd = build_seeded_producer_case(
        &eip_no_hc_decl,
        WalletSessionFormDescriptor::Eip1193BaseEip712,
        Some(&pinned_eip),
        WalletOperationKind::SignExplicitNonceIntent,
        [0x23_u8; 32],
        1,
    )
    .expect("pinned eip no-hc odd case builds");

    // Assert
    assert_eq!(
        base_pinned_ok
            .expect("base pinned producer passes")
            .cases_verified,
        4
    );
    assert!(matches!(
        unpinned_on_pinned_port,
        Err(WalletProducerContractError::AcceptedCallRefused { .. })
    ));
    assert_eq!(
        pq_pinned_ok
            .expect("pq pinned producer passes")
            .cases_verified,
        4
    );
    assert_eq!(
        eip_no_hc_ok
            .expect("eip no-hc pinned producer passes")
            .cases_verified,
        4
    );

    assert_eq!(base_case_odd.session_binding, base_session);
    assert_eq!(
        base_case_odd.plan_params.expected_session_form(),
        WalletSessionFormDescriptor::WalletConnectBaseEip712
    );
    assert_eq!(
        base_case_odd.plan_params.expected_signer_account(),
        &base_acct
    );
    assert_eq!(
        base_case_odd.plan_params.allowed_signing_schemes(),
        &BTreeSet::from([SignatureSchemeId::Secp256k1])
    );
    assert_eq!(
        base_case_odd.plan_params.allowed_actions(),
        &BTreeSet::from([IntentActionKind::Lock])
    );
    assert!(
        base_case_odd
            .plan_params
            .allowed_target_contracts()
            .iter()
            .all(|c| c.form_descriptor() == PrincipalIdFormDescriptor::EvmBytes20)
    );
    let base_req_view = base_case_odd
        .signing_request
        .as_ref()
        .expect("base signing request")
        .decode_receipt(WalletSigningRequestReceiptParams {
            accepted_form: WalletSigningRequestFormDescriptor::BaseEip712,
        })
        .expect("base req decodes");
    let WalletSigningRequestView::BaseEip712(base_req) = base_req_view else {
        panic!("expected BaseEip712 request");
    };
    assert_eq!(
        base_req.expected_signer_scheme,
        SignatureSchemeId::Secp256k1
    );
    assert_eq!(
        base_req.expected_signer_key_commitment,
        [0x3B_u8; BYTES64_IDENTIFIER_BYTES]
    );
    let base_hc = base_case_odd
        .signer_key_commitment
        .as_ref()
        .expect("admitted commitment constructed on odd case");
    let base_hc_view = base_hc
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: base_hc.form_descriptor(),
        })
        .expect("hc decodes");
    assert_eq!(base_hc_view.scheme_id, SignatureSchemeId::Secp256k1);
    assert_eq!(base_hc_view.commitment, [0x3B_u8; BYTES64_IDENTIFIER_BYTES]);

    assert_eq!(pq_case_odd.session_binding, pq_session);
    assert_eq!(
        pq_case_odd.plan_params.allowed_actions(),
        &BTreeSet::from([
            IntentActionKind::Lock,
            IntentActionKind::RotatePqKeyCommitment
        ])
    );
    assert_eq!(
        pq_case_odd.plan_params.pq_anchor_requirement(),
        WalletPqAnchorRequirement::RotationGuardedMlDsa87
    );
    assert!(
        pq_case_odd
            .plan_params
            .allowed_target_contracts()
            .iter()
            .all(|c| c.form_descriptor() == PrincipalIdFormDescriptor::ProtocolBytes64)
    );
    assert!(eip_case_odd.signer_key_commitment.is_none());
} // producer_contract_pins_active_session_and_optional_handshake_commitment

/// Covers: IW-07@v4, BS32@v4, BRANCH-CONSUMER-CONTRACT-PASS@v2
/// Contract: When active_session is Some, run_wallet_consumer_contract pins admitted boundary cases (including optional aligned HandshakeKeyCommitment) and non-session-mutating refusal baseline sessions to active_session so malformed-slot and refusal gates execute rather than active-session mismatch.
/// Arrange: dual-chain WalletConnect declaration pinned to Base and Chain_PQ active sessions on stateful pinned TestWalletPort handles.
/// Act: run run_wallet_consumer_contract with Some(active_session) and None on the pinned port, inspect admitted boundary cases and non-session-mutating malformed refusal cases, and execute malformed signing_request / signer_key_commitment / pq_rotation_anchor cases through call_wallet on the pinned port.
/// Assert: both Base and Chain_PQ pinned consumer contracts pass while unpinned fails; admitted cases pin session_binding and aligned HandshakeKeyCommitment; and malformed request, commitment, and PQ-anchor cases keep session_binding == active_session and fail with DeclarationValidation (not ChainOrAccountMismatch) with intact ticket recovery.
#[test]
fn consumer_contract_pins_active_session_for_admitted_cases_and_non_session_mutating_refusals() {
    // Arrange
    let dual_decl = canonical_walletconnect_dual_chain_declaration();
    let base_session = build_session_for(
        WalletSessionFormDescriptor::WalletConnectBaseEip712,
        account_on_chain(&dual_decl, 8_453),
        SignatureSchemeId::Secp256k1,
        0x5E_u8,
    );
    let pq_session = build_session_for(
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        account_on_chain(&dual_decl, 512_001),
        SignatureSchemeId::MlDsa87,
        0x6F_u8,
    );
    let (base_deps, _) = pinned_deps(dual_decl.clone(), base_session.clone());
    let (pq_deps, _) = pinned_deps(dual_decl.clone(), pq_session.clone());

    // Act
    let base_cons_ok = run_cons(
        base_deps.clone(),
        WalletIdentifier::WalletConnect,
        2,
        0x31,
        Some(base_session),
    );
    let unpinned_on_pinned_port =
        run_cons(base_deps, WalletIdentifier::WalletConnect, 1, 0x31, None);
    let pq_cons_ok = run_cons(
        pq_deps.clone(),
        WalletIdentifier::WalletConnect,
        2,
        0x32,
        Some(pq_session.clone()),
    );

    let pinned_pq = validate_active_session(
        &dual_decl,
        WalletIdentifier::WalletConnect,
        pq_session.clone(),
    )
    .expect("pq active session validates");
    let admitted = build_admitted_boundary_cases(&dual_decl, Some(&pinned_pq), [0x32_u8; 32])
        .expect("admitted cases build");
    let unaccepted = build_unaccepted_descriptor_cases(&dual_decl, Some(&pinned_pq), [0x32_u8; 32])
        .expect("unaccepted cases build");
    let outside = build_outside_declared_bounds_cases(&dual_decl, Some(&pinned_pq), [0x32_u8; 32])
        .expect("outside cases build");
    let malformed = build_malformed_case_for_index(
        &dual_decl,
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        Some(&pinned_pq),
        [0x32_u8; 32],
        0,
    )
    .expect("malformed cases build");

    let mut non_session_malformed_details = Vec::new();
    for case in malformed.iter().skip(1) {
        let WalletConsumerSample::ExpectedValueRefusal(refusal) = &case.sample else {
            panic!("malformed case must be ExpectedValueRefusal");
        };
        assert_eq!(refusal.session_binding, pq_session);
        let tkt_fix = refusal
            .presence_ticket
            .as_ref()
            .expect("malformed case carries ticket");
        let inbound = materialize_ticket_fixture(tkt_fix).expect("inbound ticket");
        let expected = materialize_ticket_fixture(tkt_fix).expect("expected ticket");
        let err = poll_ready(call_wallet(
            &pq_deps,
            WalletCallParams {
                identifier: WalletIdentifier::WalletConnect,
                plan_params: refusal.plan_params.clone(),
            },
            WalletCallPayload {
                execution_context: case.execution_context,
                envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                    operation: refusal.operation,
                    session_binding: refusal.session_binding.clone(),
                    signing_request: refusal.signing_request.clone(),
                    signer_key_commitment: refusal.signer_key_commitment.clone(),
                    pq_rotation_anchor: refusal.pq_rotation_anchor.clone(),
                    presence_ticket: Some(inbound),
                    session_auth_token: None,
                }),
            },
        ))
        .expect_err("malformed slot case must refuse");
        assert_eq!(err.disposition(), WalletDisposition::ValueRefusal);
        let is_decl_validation = matches!(
            err.refusal_detail(),
            Some(WalletRefusalDetail::DeclarationValidation { .. })
        );
        non_session_malformed_details.push(is_decl_validation);
        assert_eq!(err.into_unconsumed_presence_ticket(), Some(expected));
    }

    // Assert
    assert!(
        base_cons_ok
            .expect("base pinned consumer passes")
            .cases_verified
            >= 20
    );
    assert!(matches!(
        unpinned_on_pinned_port,
        Err(WalletConsumerContractError::AcceptedBoundOrFormRefused { .. })
    ));
    assert!(
        pq_cons_ok
            .expect("pq pinned consumer passes")
            .cases_verified
            >= 20
    );
    assert!(!admitted.is_empty());
    let mut saw_aligned_hc = false;
    for case in &admitted {
        let WalletConsumerSample::AdmittedBoundaryCase(adm) = &case.sample else {
            panic!("admitted case must be AdmittedBoundaryCase");
        };
        assert_eq!(adm.session_binding, pq_session);
        assert_eq!(
            adm.plan_params.expected_signing_protocol(),
            WalletSigningProtocol::ChainPqCtSignIntent
        );
        if let Some(hc) = adm.signer_key_commitment.as_ref() {
            let hc_view = hc
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: hc.form_descriptor(),
                })
                .expect("admitted hc decodes");
            assert_eq!(hc_view.scheme_id, SignatureSchemeId::MlDsa87);
            assert_eq!(hc_view.commitment, [0x6F_u8; BYTES64_IDENTIFIER_BYTES]);
            saw_aligned_hc = true;
        }
    }
    assert!(saw_aligned_hc);
    assert!(
        unaccepted
            .iter()
            .filter_map(|c| match &c.sample {
                WalletConsumerSample::ExpectedValueRefusal(r)
                    if r.session_binding.form_descriptor() == pq_session.form_descriptor() =>
                {
                    Some(&r.session_binding)
                }
                WalletConsumerSample::AdmittedBoundaryCase(_)
                | WalletConsumerSample::ExpectedValueRefusal(_) => None,
            })
            .all(|s| s == &pq_session)
    );
    assert!(
        outside
            .iter()
            .filter_map(|c| match &c.sample {
                WalletConsumerSample::ExpectedValueRefusal(r)
                    if r.session_binding
                        .decode_receipt(WalletSessionBindingReceiptParams {
                            accepted_form: r.session_binding.form_descriptor(),
                        })
                        .ok()
                        .is_some_and(
                            |v| &v.active_account == r.plan_params.expected_signer_account()
                        ) =>
                {
                    Some(&r.session_binding)
                }
                WalletConsumerSample::AdmittedBoundaryCase(_)
                | WalletConsumerSample::ExpectedValueRefusal(_) => None,
            })
            .all(|s| s == &pq_session)
    );
    assert_eq!(non_session_malformed_details.len(), 3);
    assert!(non_session_malformed_details.into_iter().all(|ok| ok));
} // consumer_contract_pins_active_session_for_admitted_cases_and_non_session_mutating_refusals
