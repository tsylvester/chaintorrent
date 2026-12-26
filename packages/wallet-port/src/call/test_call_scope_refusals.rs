//! Unit tests covering access-scope, call-bounds, signing-scheme, input-slot, and unknown-refusal-kind arms of `BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSED` in [`super::call_wallet`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::acceptance::WalletCompositionRefusal;
use crate::declaration::{
    Caip10AccountId, Eip155Caip10AccountId, Eip155Caip10AccountIdConstructorParams,
    WalletCallBounds, WalletCallBoundsConstructorParams, WalletIdentifier, WalletInput,
    WalletInputForms, WalletInputSlot, WalletOperationKind, WalletPqAnchorRequirement,
    WalletPresenceTicketPolicy, WalletSessionAuthPolicy, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequestFormDescriptor, WalletStagePlanParams,
    WalletStagePlanParamsConstructorParams, build_wallet_execution_context,
    build_wallet_session_binding, build_wallet_stage_plan_params,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
    WalletAccessScopeRefusal, WalletCompositionContractRefusal, WalletError,
    WalletFailedCapability, WalletRecoveryAction, WalletRefusedSlot,
};
use crate::port::WalletInvocationEnvelope;

use super::call_wallet;
use super::dispatch_checks::map_composition_refusal;
use super::interface::{WalletCallParams, WalletCallPayload};
use super::test_fixtures::{canonical_eip1193_declaration, single_member_deps};
use super::test_harness::{TestPortBehavior, poll_ready};

fn expected_gate_refusal(
    recovery_action: WalletRecoveryAction,
    detail: LiveWalletRefusalDetail,
) -> WalletError {
    WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: RecoverableWalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
        member_id: Some(WalletIdentifier::Eip1193),
        recovery_action,
        detail,
        unconsumed_presence_ticket: None,
    })
}

fn inspect_payload() -> WalletCallPayload {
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
    }
}

/// Covers: IW-07@v4, BS32@v4, BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSED@v3
/// Contract: call_wallet maps access-scope (chain, account, contract, action), call-bounds ceiling, unsupported signing scheme, input-slot mismatches, and unknown refusal-kind variants to exact WalletRecoveryAction and LiveWalletRefusalDetail values.
/// Arrange: Eip1193 member declaration with out-of-scope chain/account/contract/action plans, over-ceiling call bounds, unsupported Ed25519 scheme, plus direct slot-mismatch and UnknownRefusalKind* variants.
/// Act: invoke call_wallet across the six plan refusals and map_composition_refusal across all 8 input-slot variants and both UnknownRefusalKind variants.
/// Assert: every returned WalletError and mapped pair matches the exact declared recovery action and refusal detail.
#[test]
fn call_wallet_maps_access_scope_bounds_scheme_slot_and_unknown_refusals() {
    // Arrange
    let base_decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let base_deps = single_member_deps(base_decl.clone(), TestPortBehavior::Conformant);
    let base_account = base_decl
        .access_scope()
        .allowed_accounts()
        .iter()
        .next()
        .expect("account")
        .clone();
    let other_chain =
        Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 1 })
            .expect("chain 1");
    let other_chain_account =
        Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
            chain_id: other_chain.clone(),
            address_bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
        })
        .expect("account on chain 1")
        .into_caip10_account_id();
    let other_account =
        Caip10AccountId::try_from_caip10_text(&format!("eip155:8453:0x{}", "88".repeat(20)))
            .expect("other Base account");
    let other_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0xAB_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("other EVM contract");
    let higher_bounds = WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
        signing_deadline_millis: base_decl.call_bounds().signing_deadline_millis() + 1,
        max_rpc_response_bytes: base_decl.call_bounds().max_rpc_response_bytes(),
        max_transient_retries: base_decl.call_bounds().max_transient_retries(),
        initial_backoff_millis: base_decl.call_bounds().initial_backoff_millis(),
        max_backoff_millis: base_decl.call_bounds().max_backoff_millis(),
    })
    .expect("higher bounds");

    let make_plan = |account: Caip10AccountId,
                     contracts: BTreeSet<PrincipalId>,
                     actions: BTreeSet<IntentActionKind>,
                     schemes: BTreeSet<SignatureSchemeId>,
                     bounds: WalletCallBounds| {
        WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
            operation: WalletOperationKind::InspectActiveSession,
            target_chain_id: account.chain_id().clone(),
            expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
            expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
            expected_signing_request_form: None,
            expected_signer_account: account,
            allowed_target_contracts: contracts,
            allowed_actions: actions,
            allowed_signing_schemes: schemes,
            pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
            presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
            session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
            call_bounds: bounds,
        })
        .expect("plan builds")
    };

    let def_contracts = base_decl.access_scope().allowed_contracts().clone();
    let def_actions = BTreeSet::from([IntentActionKind::Lock]);
    let def_schemes = BTreeSet::from([SignatureSchemeId::Secp256k1]);
    let def_bounds = base_decl.call_bounds();

    let hc =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides::default());
    let pq = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default());
    let sample_plan = build_wallet_stage_plan_params(Default::default());
    let sample_forms = WalletInputForms {
        operation: WalletOperationKind::SignExplicitNonceIntent,
        session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
        signing_request_form: Some(WalletSigningRequestFormDescriptor::BaseEip712),
        signer_commitment_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
        pq_rotation_anchor_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        presence_ticket_form: None,
        session_auth_secret_form: None,
    };
    let slot_cases = [
        (
            WalletCompositionRefusal::SessionSlotFormMismatch {
                expected_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
                actual_form: WalletSessionFormDescriptor::WalletConnectBaseEip712,
            },
            WalletInputSlot::SessionBinding,
        ),
        (
            WalletCompositionRefusal::UnexpectedSigningRequestSlot {
                actual_form: WalletSigningRequestFormDescriptor::BaseEip712,
            },
            WalletInputSlot::SigningRequest,
        ),
        (
            WalletCompositionRefusal::MissingSigningRequestSlot {
                expected_form: WalletSigningRequestFormDescriptor::BaseEip712,
            },
            WalletInputSlot::SigningRequest,
        ),
        (
            WalletCompositionRefusal::SigningRequestSlotFormMismatch {
                expected_form: WalletSigningRequestFormDescriptor::BaseEip712,
                actual_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
            },
            WalletInputSlot::SigningRequest,
        ),
        (
            WalletCompositionRefusal::SignerCommitmentFormNotAccepted {
                member_id: WalletIdentifier::Eip1193,
                actual_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            WalletInputSlot::SignerKeyCommitment,
        ),
        (
            WalletCompositionRefusal::SignerCommitmentDisjointFromPlanSchemes {
                actual_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            WalletInputSlot::SignerKeyCommitment,
        ),
        (
            WalletCompositionRefusal::PqAnchorPolicyUnsatisfied {
                required_policy: WalletPqAnchorRequirement::InitialOrRotatedMlDsa87,
                actual_form: None,
            },
            WalletInputSlot::PqRotationAnchor,
        ),
        (
            WalletCompositionRefusal::PqAnchorFormNotAcceptedByMember {
                member_id: WalletIdentifier::Eip1193,
                actual_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
            WalletInputSlot::PqRotationAnchor,
        ),
    ];

    // Act
    let call_plan_err = |plan_params: WalletStagePlanParams| {
        poll_ready(call_wallet(
            &base_deps,
            WalletCallParams {
                identifier: WalletIdentifier::Eip1193,
                plan_params,
            },
            inspect_payload(),
        ))
        .expect_err("plan refusal must fail closed")
    };
    let chain_err = call_plan_err(make_plan(
        other_chain_account,
        def_contracts.clone(),
        def_actions.clone(),
        def_schemes.clone(),
        def_bounds,
    ));
    let acct_err = call_plan_err(make_plan(
        other_account.clone(),
        def_contracts.clone(),
        def_actions.clone(),
        def_schemes.clone(),
        def_bounds,
    ));
    let contract_err = call_plan_err(make_plan(
        base_account.clone(),
        BTreeSet::from([other_contract.clone()]),
        def_actions.clone(),
        def_schemes.clone(),
        def_bounds,
    ));
    let action_err = call_plan_err(make_plan(
        base_account.clone(),
        def_contracts.clone(),
        BTreeSet::from([IntentActionKind::Grant]),
        def_schemes.clone(),
        def_bounds,
    ));
    let bounds_err = call_plan_err(make_plan(
        base_account.clone(),
        def_contracts.clone(),
        def_actions,
        def_schemes,
        higher_bounds,
    ));
    let scheme_err = poll_ready(call_wallet(
        &base_deps,
        WalletCallParams {
            identifier: WalletIdentifier::Eip1193,
            plan_params: make_plan(
                base_account,
                def_contracts,
                BTreeSet::from([IntentActionKind::Lock, IntentActionKind::Deliver]),
                BTreeSet::from([SignatureSchemeId::Ed25519]),
                def_bounds,
            ),
        },
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: build_wallet_session_binding(Default::default()),
                signing_request: None,
                signer_key_commitment: Some(hc.clone()),
                pq_rotation_anchor: Some(pq.clone()),
                presence_ticket: None,
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("unsupported scheme must fail closed");
    let mapped_slot_results: Vec<(
        WalletRecoveryAction,
        LiveWalletRefusalDetail,
        WalletInputSlot,
    )> = slot_cases
        .into_iter()
        .map(|(refusal, expected_slot)| {
            let (action, detail) = map_composition_refusal(refusal, &sample_plan, sample_forms);
            (action, detail, expected_slot)
        })
        .collect();
    let unknown_name_mapped = map_composition_refusal(
        WalletCompositionRefusal::UnknownRefusalKindName {
            unrecognized_name: "bogus".to_owned(),
        },
        &sample_plan,
        sample_forms,
    );
    let unknown_wire_mapped = map_composition_refusal(
        WalletCompositionRefusal::UnknownRefusalKindWireCode { wire_code: 99 },
        &sample_plan,
        sample_forms,
    );

    // Assert
    assert_eq!(
        chain_err,
        expected_gate_refusal(
            WalletRecoveryAction::SwitchChainOrAccount,
            LiveWalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Chain {
                    chain_id: Box::new(other_chain.into_caip2_chain_id()),
                },
            },
        )
    );
    assert_eq!(
        acct_err,
        expected_gate_refusal(
            WalletRecoveryAction::SwitchChainOrAccount,
            LiveWalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Account {
                    account: Box::new(other_account),
                },
            },
        )
    );
    assert_eq!(
        contract_err,
        expected_gate_refusal(
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::TargetContract {
                    target_contract: Box::new(other_contract),
                    expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            },
        )
    );
    assert_eq!(
        action_err,
        expected_gate_refusal(
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Action {
                    action_kind: IntentActionKind::Grant,
                },
            },
        )
    );
    assert_eq!(
        bounds_err,
        expected_gate_refusal(
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::CallBoundsExceedMemberCeiling {
                    plan_bounds: Box::new(higher_bounds),
                    member_bounds: Box::new(def_bounds),
                },
            },
        )
    );
    assert_eq!(
        scheme_err,
        expected_gate_refusal(
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::SignerAuthority {
                action_kind: IntentActionKind::Lock,
                actual_scheme: SignatureSchemeId::Ed25519,
                pq_anchor_form: Some(pq.form_descriptor()),
                signer_commitment_form: Some(hc.form_descriptor()),
            },
        )
    );
    for (action, detail, expected_slot) in mapped_slot_results {
        assert_eq!(action, WalletRecoveryAction::CorrectRequestOrAccessScope);
        assert_eq!(
            detail,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Input {
                    slot: expected_slot,
                },
            }
        );
    }
    assert_eq!(
        unknown_name_mapped,
        (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindName {
                    unrecognized_name: "bogus".to_owned(),
                },
            }
        )
    );
    assert_eq!(
        unknown_wire_mapped,
        (
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindWireCode {
                    wire_code: 99,
                },
            }
        )
    );
} // call_wallet_maps_access_scope_bounds_scheme_slot_and_unknown_refusals
