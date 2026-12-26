//! Unit tests covering namespace, execution-scope, session-form-member, operation, and declaration-contract arms of `BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSED` in [`super::call_wallet`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use protocol_products::deployment_identity::EVM_PRINCIPAL_ID_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentActionKind,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    Eip155Caip10AccountId, Eip155Caip10AccountIdConstructorParams, WalletCrossSlotRelation,
    WalletExecutionContext, WalletExecutionContextConstructorParams, WalletIdentifier, WalletInput,
    WalletInputSlot, WalletMemberDeclarationConstructorParamsOverrides, WalletOperationKind,
    WalletOutputSlotInheritance, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
    WalletSessionAuthPolicy, WalletSessionBindingConstructorParamsOverrides,
    WalletSessionFormDescriptor, WalletSigningProtocol, WalletStagePlanParams,
    WalletStagePlanParamsConstructorParams, build_wallet_execution_context,
    build_wallet_member_declaration, build_wallet_session_binding,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
    WalletCompositionContractRefusal, WalletError, WalletFailedCapability, WalletRecoveryAction,
    WalletRefusedSlot,
};
use crate::port::WalletInvocationEnvelope;

use super::call_wallet;
use super::interface::{WalletCallParams, WalletCallPayload};
use super::mock::build_wallet_call_params;
use super::test_fixtures::{
    canonical_eip1193_declaration, canonical_walletconnect_chain_pq_declaration,
    plan_for_chain_pq_sign, signing_request_for_base, signing_request_for_chain_pq,
    single_member_deps,
};
use super::test_harness::{TestPortBehavior, make_presence_ticket, poll_ready};

fn expected_gate_refusal(
    recovery_action: WalletRecoveryAction,
    detail: LiveWalletRefusalDetail,
    ticket_bytes: Option<&[u8]>,
) -> WalletError {
    WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: RecoverableWalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
        member_id: Some(WalletIdentifier::Eip1193),
        recovery_action,
        detail,
        unconsumed_presence_ticket: ticket_bytes.map(make_presence_ticket),
    })
}

fn sign_payload(
    execution_context: WalletExecutionContext,
    nonce: u64,
    ticket_bytes: Option<&[u8]>,
) -> WalletCallPayload {
    WalletCallPayload {
        execution_context,
        envelope: WalletInvocationEnvelope::Fresh(WalletInput {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            session_binding: build_wallet_session_binding(Default::default()),
            signing_request: Some(signing_request_for_base(nonce)),
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket: ticket_bytes.map(make_presence_ticket),
            session_auth_token: None,
        }),
    }
}

fn inspect_payload(ticket_bytes: Option<&[u8]>) -> WalletCallPayload {
    WalletCallPayload {
        execution_context: build_wallet_execution_context(Default::default()),
        envelope: WalletInvocationEnvelope::Fresh(WalletInput {
            operation: WalletOperationKind::InspectActiveSession,
            session_binding: build_wallet_session_binding(Default::default()),
            signing_request: None,
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket: ticket_bytes.map(make_presence_ticket),
            session_auth_token: None,
        }),
    }
}

/// Covers: IW-07@v4, BS32@v4, BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSED@v3
/// Contract: call_wallet maps namespace, execution-scope, plan session-form member, operation, and declaration-contract refusals to exact recovery actions and LiveWalletRefusalDetail while preserving presence_ticket by move.
/// Arrange: Eip1193 member declaration tested against Chain_PQ namespace (BS32), SagaCompensation scope, WalletConnectBaseEip712 plan, unaccepted SignExplicitNonceIntent operation, mismatched input operation, missing cross-slot relation, and missing output inheritance rule.
/// Act: invoke call_wallet across each configuration.
/// Assert: every returned WalletError equals the exact expected ValueRefusal with intact moved presence_ticket.
#[test]
fn call_wallet_maps_namespace_scope_operation_and_declaration_refusals() {
    // Arrange
    let base_decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let base_deps = single_member_deps(base_decl.clone(), TestPortBehavior::Conformant);
    let pq_decl = canonical_walletconnect_chain_pq_declaration(
        WalletSessionAuthPolicy::NoTransportAuthSecret,
    );
    let pq_plan = plan_for_chain_pq_sign(
        &pq_decl,
        WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
    );
    let ticket = b"ACCEPT_REFUSE_TK";

    let comp_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaCompensation,
        correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .expect("valid compensation key");
    let comp_ctx = WalletExecutionContext::try_new(WalletExecutionContextConstructorParams {
        idempotency_key: comp_key,
        input_fingerprint: build_wallet_execution_context(Default::default()).input_fingerprint(),
    })
    .expect("valid execution context");

    let base_chain =
        Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })
            .expect("valid chain");
    let base_account = Eip155Caip10AccountId::try_new(Eip155Caip10AccountIdConstructorParams {
        chain_id: base_chain.clone(),
        address_bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
    })
    .expect("valid account")
    .into_caip10_account_id();
    let wc_base_plan = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation: WalletOperationKind::InspectActiveSession,
        target_chain_id: base_chain.into_caip2_chain_id(),
        expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
        expected_session_form: WalletSessionFormDescriptor::WalletConnectBaseEip712,
        expected_signing_request_form: None,
        expected_signer_account: base_account,
        allowed_target_contracts: base_decl.access_scope().allowed_contracts().clone(),
        allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
        allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
        pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
        presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
        session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
        call_bounds: base_decl.call_bounds(),
    })
    .expect("valid wc base plan");

    let inspect_only_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([WalletOperationKind::InspectActiveSession])),
            ..Default::default()
        });
    let missing_rel_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            required_cross_slot_relations: Some(BTreeSet::from([
                WalletCrossSlotRelation::SessionAndRequestAgreeOnChainAndAccount,
            ])),
            ..Default::default()
        });
    let missing_rule_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            output_inheritance_rules: Some(BTreeSet::from([
                WalletOutputSlotInheritance::canonical().verified_session_member,
            ])),
            ..Default::default()
        });

    // Act
    let ns_err = poll_ready(call_wallet(
        &base_deps,
        WalletCallParams {
            identifier: WalletIdentifier::Eip1193,
            plan_params: pq_plan,
        },
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: build_wallet_session_binding(
                    WalletSessionBindingConstructorParamsOverrides {
                        form_descriptor: Some(
                            WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                        ),
                        view: None,
                    },
                ),
                signing_request: Some(signing_request_for_chain_pq(1)),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(make_presence_ticket(ticket)),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("Eip1193 must refuse Chain_PQ per BS32");

    let scope_err = poll_ready(call_wallet(
        &base_deps,
        build_wallet_call_params(Default::default()),
        sign_payload(comp_ctx, 4, Some(ticket)),
    ))
    .expect_err("SagaCompensation scope must fail closed");

    let member_mismatch_err = poll_ready(call_wallet(
        &base_deps,
        WalletCallParams {
            identifier: WalletIdentifier::Eip1193,
            plan_params: wc_base_plan,
        },
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: build_wallet_session_binding(
                    WalletSessionBindingConstructorParamsOverrides {
                        form_descriptor: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
                        view: None,
                    },
                ),
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(make_presence_ticket(ticket)),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("PlanSessionFormMemberMismatch must fail closed");

    let default_ctx = build_wallet_execution_context(Default::default());
    let op_unaccepted_err = poll_ready(call_wallet(
        &single_member_deps(inspect_only_decl, TestPortBehavior::Conformant),
        build_wallet_call_params(Default::default()),
        sign_payload(default_ctx, 5, None),
    ))
    .expect_err("unaccepted operation must fail closed");

    let input_op_err = poll_ready(call_wallet(
        &base_deps,
        build_wallet_call_params(Default::default()),
        inspect_payload(None),
    ))
    .expect_err("input operation mismatch must fail closed");

    let missing_rel_err = poll_ready(call_wallet(
        &single_member_deps(missing_rel_decl, TestPortBehavior::Conformant),
        build_wallet_call_params(Default::default()),
        sign_payload(default_ctx, 6, None),
    ))
    .expect_err("missing cross-slot relation must fail closed");

    let missing_rule_err = poll_ready(call_wallet(
        &single_member_deps(missing_rule_decl, TestPortBehavior::Conformant),
        build_wallet_call_params(Default::default()),
        sign_payload(default_ctx, 7, None),
    ))
    .expect_err("missing output inheritance rule must fail closed");

    // Assert
    assert_eq!(
        ns_err,
        expected_gate_refusal(
            WalletRecoveryAction::SelectConfiguredMember,
            LiveWalletRefusalDetail::NamespaceOrProtocol {
                wallet_identifier: WalletIdentifier::Eip1193,
                namespace: Caip2ChainNamespace::ChainPq,
                protocol: WalletSigningProtocol::ChainPqCtSignIntent,
            },
            Some(ticket),
        )
    );
    assert_eq!(
        ns_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(ticket))
    );
    assert_eq!(
        scope_err,
        expected_gate_refusal(
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::UnsupportedExecutionScope {
                    actual_scope: IdempotencyScopeKind::SagaCompensation,
                },
            },
            Some(ticket),
        )
    );
    assert_eq!(
        scope_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(ticket))
    );
    assert_eq!(
        member_mismatch_err,
        expected_gate_refusal(
            WalletRecoveryAction::SelectConfiguredMember,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Input {
                    slot: WalletInputSlot::SessionBinding,
                },
            },
            Some(ticket),
        )
    );
    assert_eq!(
        member_mismatch_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(ticket))
    );
    assert_eq!(
        op_unaccepted_err,
        expected_gate_refusal(
            WalletRecoveryAction::SelectConfiguredMember,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Operation {
                    received: WalletOperationKind::SignExplicitNonceIntent,
                },
            },
            None,
        )
    );
    assert_eq!(
        input_op_err,
        expected_gate_refusal(
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Operation {
                    received: WalletOperationKind::InspectActiveSession,
                },
            },
            None,
        )
    );
    assert_eq!(
        missing_rel_err,
        expected_gate_refusal(
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::MissingRequiredCrossSlotRelation {
                    operation: WalletOperationKind::SignExplicitNonceIntent,
                    missing_relation:
                        WalletCrossSlotRelation::TargetAndActionWithinHolderAccessScope,
                },
            },
            None,
        )
    );
    assert_eq!(
        missing_rule_err,
        expected_gate_refusal(
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::MissingOutputInheritanceRule {
                    operation: WalletOperationKind::SignExplicitNonceIntent,
                    missing_rule: WalletOutputSlotInheritance::canonical()
                        .verified_session_namespace,
                },
            },
            None,
        )
    );
} // call_wallet_maps_namespace_scope_operation_and_declaration_refusals
