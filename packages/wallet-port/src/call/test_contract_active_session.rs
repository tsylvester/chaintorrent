//! Unit tests covering `active_session` admission validation (`InvalidActiveSession`) and shared pinning test helpers for [`super::run_wallet_producer_contract`] and [`super::run_wallet_consumer_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    Caip10AccountId, Eip155Caip10AccountId, Eip155Caip10AccountIdConstructorParams,
    WalletAccessScope, WalletAccessScopeConstructorParams, WalletCustodyIsolationPosture,
    WalletIdentifier, WalletMemberDeclaration, WalletMemberDeclarationConstructorParams,
    WalletSessionAuthPolicy, WalletSessionBinding, WalletSessionBindingConstructorParams,
    WalletSessionBindingView, WalletSessionFormDescriptor, build_malformed_wallet_session_binding,
};

use super::interface::{WalletCallDeps, WalletRegisteredMember};
use super::interface_contract::{
    WalletConsumerContractDeps, WalletConsumerContractError, WalletConsumerContractParams,
    WalletConsumerContractPayload, WalletConsumerContractReturn, WalletProducerContractDeps,
    WalletProducerContractError, WalletProducerContractParams, WalletProducerContractPayload,
    WalletProducerContractReturn,
};
use super::test_fixtures::{
    canonical_eip1193_declaration, canonical_walletconnect_chain_pq_declaration,
    canonical_walletconnect_dual_chain_declaration,
};
use super::test_harness::{TestWalletPort, poll_ready};
use super::{run_wallet_consumer_contract, run_wallet_producer_contract};

pub(super) fn build_session_for(
    form_descriptor: WalletSessionFormDescriptor,
    account: Caip10AccountId,
    signer_scheme: SignatureSchemeId,
    commitment_fill: u8,
) -> WalletSessionBinding {
    WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
        form_descriptor,
        view: WalletSessionBindingView {
            wallet_identifier: form_descriptor.wallet_identifier(),
            active_chain_id: account.chain_id().clone(),
            active_account: account,
            signing_protocol: form_descriptor.signing_protocol(),
            signer_scheme,
            signer_key_commitment: [commitment_fill; BYTES64_IDENTIFIER_BYTES],
            isolation_posture: WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets,
        },
    })
    .expect("valid test session binding builds")
}

pub(super) fn pinned_deps(
    declaration: WalletMemberDeclaration,
    pinned_session: WalletSessionBinding,
) -> (WalletCallDeps, Arc<AtomicUsize>) {
    let id = declaration.member_id();
    let (port, count) = TestWalletPort::handle_pinned(id, pinned_session);
    (
        WalletCallDeps {
            members: BTreeMap::from([(id, WalletRegisteredMember { declaration, port })]),
        },
        count,
    )
}

pub(super) fn declaration_with_custom_scope_and_forms(
    template: &WalletMemberDeclaration,
    access_scope: WalletAccessScope,
    accepted_signer_commitment_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    accepted_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    supported_signing_schemes: BTreeSet<SignatureSchemeId>,
) -> WalletMemberDeclaration {
    WalletMemberDeclaration::try_new(WalletMemberDeclarationConstructorParams {
        member_id: template.member_id(),
        access_scope,
        call_bounds: template.call_bounds(),
        accepted_operations: template.accepted_operations().clone(),
        accepted_session_forms: template.accepted_session_forms().clone(),
        accepted_signing_request_forms: template.accepted_signing_request_forms().clone(),
        accepted_signer_commitment_forms,
        accepted_pq_anchor_forms,
        accepted_presence_ticket_payload_kinds: template
            .accepted_presence_ticket_payload_kinds()
            .clone(),
        session_auth_policy: template.session_auth_policy(),
        supported_signing_schemes,
        emitted_signed_intent_forms: template.emitted_signed_intent_forms().clone(),
        output_inheritance_rules: template.output_inheritance_rules().clone(),
        required_cross_slot_relations: template.required_cross_slot_relations().clone(),
        declared_inner_families: template.declared_inner_families().clone(),
        isolation_posture: template.isolation_posture(),
        effect_posture: template.effect_posture(),
        crash_repetition: template.crash_repetition(),
    })
    .expect("custom wallet declaration builds")
}

pub(super) fn account_on_chain(decl: &WalletMemberDeclaration, chain_id: u64) -> Caip10AccountId {
    decl.access_scope()
        .allowed_accounts()
        .iter()
        .find(|a| a.chain_id().chain_id() == chain_id)
        .expect("expected account on chain")
        .clone()
}

pub(super) fn run_prod(
    call_deps: WalletCallDeps,
    identifier: WalletIdentifier,
    proptest_cases: u32,
    seed_byte: u8,
    active_session: Option<WalletSessionBinding>,
) -> WalletProducerContractReturn {
    poll_ready(run_wallet_producer_contract(
        &WalletProducerContractDeps { call_deps },
        WalletProducerContractParams {
            identifier,
            proptest_cases,
            seed: [seed_byte; 32],
        },
        WalletProducerContractPayload {
            active_session,
            regression_cases: Vec::new(),
        },
    ))
}

pub(super) fn run_cons(
    call_deps: WalletCallDeps,
    identifier: WalletIdentifier,
    proptest_cases: u32,
    seed_byte: u8,
    active_session: Option<WalletSessionBinding>,
) -> WalletConsumerContractReturn {
    poll_ready(run_wallet_consumer_contract(
        &WalletConsumerContractDeps { call_deps },
        WalletConsumerContractParams {
            identifier,
            proptest_cases,
            seed: [seed_byte; 32],
        },
        WalletConsumerContractPayload {
            active_session,
            regression_cases: Vec::new(),
        },
    ))
}

/// Covers: IW-07@v2, BS32@v2, BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS-OR-MEMBER@v2, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-MEMBER@v2, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE@v2
/// Contract: run_wallet_producer_contract and run_wallet_consumer_contract refuse every active_session violating any of the eight declaration admission invariants ahead of sample generation or port invocation, returning secret-free InvalidActiveSession with Error::source() == None.
/// Arrange: eight (declaration, invalid_active_session) pairs exercising member mismatch, unaccepted session form, corrupt receipt decode, out-of-scope chain, out-of-scope account, unsupported signer scheme, zero scheme-compatible allowed action, and zero width-matched allowed contract.
/// Act: invoke both run_wallet_producer_contract and run_wallet_consumer_contract for each invalid pair and inspect port invocation counts, Display text, and Error::source().
/// Assert: all eight cases return InvalidActiveSession on both runners with zero port calls, non-empty secret-free Display text containing no raw commitment bytes, and Error::source() == None.
#[test]
fn contract_runners_refuse_all_eight_invalid_active_session_invariants_without_port_calls() {
    // Arrange
    let eip_decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let eip_acct = eip_decl
        .access_scope()
        .allowed_accounts()
        .iter()
        .next()
        .expect("EIP-1193 account")
        .clone();
    let pq_decl = canonical_walletconnect_chain_pq_declaration(
        WalletSessionAuthPolicy::NoTransportAuthSecret,
    );
    let dual_decl = canonical_walletconnect_dual_chain_declaration();
    let wc_base_acct = dual_decl
        .access_scope()
        .allowed_accounts()
        .iter()
        .find(|a| a.chain_id().chain_id() == 8_453)
        .expect("WalletConnect Base account")
        .clone();
    let wc_pq_contract = dual_decl
        .access_scope()
        .allowed_contracts()
        .iter()
        .find(|c| c.form_descriptor() == PrincipalIdFormDescriptor::ProtocolBytes64)
        .expect("WalletConnect PQ contract")
        .clone();

    let other_chain =
        Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 1 })
            .expect("chain 1");
    let out_chain_acct = Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
        chain_id: other_chain,
        address_bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
    })
    .expect("out-of-scope chain account")
    .into_caip10_account_id();

    let same_chain =
        Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })
            .expect("chain 8453");
    let out_acct = Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
        chain_id: same_chain,
        address_bytes: [0x99_u8; EVM_PRINCIPAL_ID_BYTES],
    })
    .expect("out-of-scope same-chain account")
    .into_caip10_account_id();

    let rotation_only_scope = WalletAccessScope::try_new(WalletAccessScopeConstructorParams {
        wallet_identifier: WalletIdentifier::WalletConnect,
        allowed_chains: dual_decl.access_scope().allowed_chains().clone(),
        allowed_accounts: dual_decl.access_scope().allowed_accounts().clone(),
        allowed_contracts: dual_decl.access_scope().allowed_contracts().clone(),
        allowed_actions: BTreeSet::from([IntentActionKind::RotatePqKeyCommitment]),
    })
    .expect("rotation-only scope builds");
    let rotation_only_decl = declaration_with_custom_scope_and_forms(
        &dual_decl,
        rotation_only_scope,
        dual_decl.accepted_signer_commitment_forms().clone(),
        dual_decl.accepted_pq_anchor_forms().clone(),
        dual_decl.supported_signing_schemes().clone(),
    );

    let pq_contract_only_scope = WalletAccessScope::try_new(WalletAccessScopeConstructorParams {
        wallet_identifier: WalletIdentifier::WalletConnect,
        allowed_chains: dual_decl.access_scope().allowed_chains().clone(),
        allowed_accounts: dual_decl.access_scope().allowed_accounts().clone(),
        allowed_contracts: BTreeSet::from([wc_pq_contract]),
        allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
    })
    .expect("pq-contract-only scope builds");
    let pq_contract_only_decl = declaration_with_custom_scope_and_forms(
        &dual_decl,
        pq_contract_only_scope,
        dual_decl.accepted_signer_commitment_forms().clone(),
        dual_decl.accepted_pq_anchor_forms().clone(),
        dual_decl.supported_signing_schemes().clone(),
    );

    let sentinel_fill = 0xDE_u8;
    let valid_eip_session = build_session_for(
        WalletSessionFormDescriptor::Eip1193BaseEip712,
        eip_acct.clone(),
        SignatureSchemeId::Secp256k1,
        0x11_u8,
    );
    let invalid_cases: Vec<(&str, WalletMemberDeclaration, WalletSessionBinding)> = vec![
        (
            "member_mismatch",
            eip_decl.clone(),
            build_session_for(
                WalletSessionFormDescriptor::WalletConnectBaseEip712,
                wc_base_acct.clone(),
                SignatureSchemeId::Secp256k1,
                sentinel_fill,
            ),
        ),
        (
            "unaccepted_session_form",
            pq_decl,
            build_session_for(
                WalletSessionFormDescriptor::WalletConnectBaseEip712,
                wc_base_acct.clone(),
                SignatureSchemeId::Secp256k1,
                sentinel_fill,
            ),
        ),
        (
            "corrupt_receipt",
            eip_decl.clone(),
            build_malformed_wallet_session_binding(
                crate::declaration::MalformedWalletSessionBindingParamsOverrides {
                    form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
                    raw_bytes: Some(vec![sentinel_fill; 4]),
                },
            ),
        ),
        (
            "chain_outside_scope",
            eip_decl.clone(),
            build_session_for(
                WalletSessionFormDescriptor::Eip1193BaseEip712,
                out_chain_acct,
                SignatureSchemeId::Secp256k1,
                sentinel_fill,
            ),
        ),
        (
            "account_outside_scope",
            eip_decl.clone(),
            build_session_for(
                WalletSessionFormDescriptor::Eip1193BaseEip712,
                out_acct,
                SignatureSchemeId::Secp256k1,
                sentinel_fill,
            ),
        ),
        (
            "unsupported_signer_scheme",
            eip_decl,
            build_session_for(
                WalletSessionFormDescriptor::Eip1193BaseEip712,
                eip_acct,
                SignatureSchemeId::MlDsa87,
                sentinel_fill,
            ),
        ),
        (
            "zero_scheme_compatible_action",
            rotation_only_decl,
            build_session_for(
                WalletSessionFormDescriptor::WalletConnectBaseEip712,
                wc_base_acct.clone(),
                SignatureSchemeId::Secp256k1,
                sentinel_fill,
            ),
        ),
        (
            "zero_width_matched_contract",
            pq_contract_only_decl,
            build_session_for(
                WalletSessionFormDescriptor::WalletConnectBaseEip712,
                wc_base_acct,
                SignatureSchemeId::Secp256k1,
                sentinel_fill,
            ),
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        WalletProducerContractError,
        WalletConsumerContractError,
        usize,
    )> = invalid_cases
        .into_iter()
        .map(|(label, decl, bad_session)| {
            let id = decl.member_id();
            let (call_deps, counter) = pinned_deps(decl, valid_eip_session.clone());
            let prod_err = run_prod(call_deps.clone(), id, 1, 0x17, Some(bad_session.clone()))
                .expect_err("producer contract must refuse invalid active_session");
            let cons_err = run_cons(call_deps, id, 1, 0x17, Some(bad_session))
                .expect_err("consumer contract must refuse invalid active_session");
            (label, prod_err, cons_err, counter.load(Ordering::Relaxed))
        })
        .collect();

    // Assert
    for (label, prod_err, cons_err, invocations) in results {
        assert!(
            matches!(
                &prod_err,
                WalletProducerContractError::InvalidActiveSession { reason } if !reason.is_empty()
            ),
            "producer case {label} returned unexpected error: {prod_err}"
        );
        assert!(
            matches!(
                &cons_err,
                WalletConsumerContractError::InvalidActiveSession { reason } if !reason.is_empty()
            ),
            "consumer case {label} returned unexpected error: {cons_err}"
        );
        assert!(
            prod_err.source().is_none(),
            "producer {label} source must be None"
        );
        assert!(
            cons_err.source().is_none(),
            "consumer {label} source must be None"
        );
        let prod_msg = prod_err.to_string().to_lowercase();
        let cons_msg = cons_err.to_string().to_lowercase();
        assert!(
            !prod_msg.contains("dedede"),
            "producer {label} leaked bytes: {prod_msg}"
        );
        assert!(
            !cons_msg.contains("dedede"),
            "consumer {label} leaked bytes: {cons_msg}"
        );
        assert_eq!(invocations, 0, "case {label} invoked port before rejecting");
    }
} // contract_runners_refuse_all_eight_invalid_active_session_invariants_without_port_calls
