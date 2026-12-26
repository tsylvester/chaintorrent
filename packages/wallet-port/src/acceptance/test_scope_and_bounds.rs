//! Unit tests for `accept_wallet_forms` execution-scope, member-namespace (`BS32`), operation, least-authority `WalletAccessScope`, and `WalletCallBounds` refusal branches.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};

use crate::declaration::{
    Caip10AccountIdConstructorParamsOverrides, WalletCallBoundsConstructorParamsOverrides,
    WalletIdentifier, WalletInputFormsOverrides, WalletMemberDeclarationConstructorParamsOverrides,
    WalletOperationKind, WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
    WalletStagePlanParamsConstructorParamsOverrides, build_caip10_account_id,
    build_wallet_call_bounds, build_wallet_input_forms, build_wallet_member_declaration,
    build_wallet_stage_plan_params,
};

use super::accept_wallet_forms;
use super::interface::WalletCompositionRefusal;
use super::mock::{
    AcceptWalletFormsDepsOverrides, AcceptWalletFormsParamsOverrides,
    AcceptWalletFormsPayloadOverrides, build_accept_wallet_forms_deps,
    build_accept_wallet_forms_params, build_accept_wallet_forms_payload,
};

/// Covers: IC-05@v3, IW-07@v3, BRANCH-EXECUTION-SCOPE-REFUSED@v3
/// Contract: accept_wallet_forms refuses SagaRun, SagaCompensation, and SagaFinalizer execution scopes because wallet-port is signing-only non-irreversible and admits only StageExecution and InnerFamilyCall.
/// Arrange: valid Base Eip1193 declaration, plan params, and input forms paired with each refused IdempotencyScopeKind.
/// Act: invoke accept_wallet_forms for SagaRun, SagaCompensation, and SagaFinalizer.
/// Assert: each call returns Err(WalletCompositionRefusal::ExecutionScopeUnsupported { actual_scope }) with refused_input_slot() == None.
#[test]
fn refuses_saga_run_compensation_and_finalizer_execution_scopes() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides::default());
    let refused_scopes = [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];

    // Act
    let results: Vec<_> = refused_scopes
        .into_iter()
        .map(|actual_scope| {
            let params = build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
                execution_scope: Some(actual_scope),
                ..AcceptWalletFormsParamsOverrides::default()
            });
            (actual_scope, accept_wallet_forms(&deps, params, payload))
        })
        .collect();

    // Assert
    for (actual_scope, result) in results {
        let expected = WalletCompositionRefusal::ExecutionScopeUnsupported { actual_scope };
        assert_eq!(result, Err(expected));
        if let Err(refusal) = result {
            assert_eq!(refusal.refused_input_slot(), None);
        }
    }
} // refuses_saga_run_compensation_and_finalizer_execution_scopes

/// Covers: IC-05@v3, BS32@v3, BRANCH-MEMBER-NAMESPACE-OR-SESSION-MEMBER-REFUSED@v3
/// Contract: accept_wallet_forms refuses Eip1193 declarations targeting Chain_PQ and refuses plan session forms belonging to a different wallet member than the declaration.
/// Arrange: (1) Eip1193 declaration with a Chain_PQ stage plan; (2) Eip1193 declaration with a WalletConnectBaseEip712 plan; (3) WalletConnect declaration with an Eip1193BaseEip712 plan.
/// Act: invoke accept_wallet_forms on all three mismatched configurations.
/// Assert: returns NamespaceUnsupportedByMember for Eip1193+ChainPq and PlanSessionFormMemberMismatch for both cross-member Base plans.
#[test]
fn refuses_unsupported_member_namespace_and_plan_session_member_mismatch() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let eip1193_decl = build_wallet_member_declaration(
        WalletMemberDeclarationConstructorParamsOverrides::default(),
    );
    let wc_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let chain_pq = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_plan = build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
        target_chain_id: Some(chain_pq),
        ..WalletStagePlanParamsConstructorParamsOverrides::default()
    });
    let pq_payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            session_form: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
            signing_request_form: Some(Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent)),
            ..WalletInputFormsOverrides::default()
        })),
    });
    let wc_base_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            expected_session_form: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });
    let eip1193_base_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides::default());
    let base_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides::default());

    // Act
    let eip1193_on_pq = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(eip1193_decl.clone()),
            plan_params: Some(pq_plan),
            execution_scope: Some(IdempotencyScopeKind::StageExecution),
        }),
        pq_payload,
    );
    let eip1193_with_wc_plan = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(eip1193_decl),
            plan_params: Some(wc_base_plan),
            execution_scope: Some(IdempotencyScopeKind::StageExecution),
        }),
        base_payload,
    );
    let wc_with_eip1193_plan = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(wc_decl),
            plan_params: Some(eip1193_base_plan),
            execution_scope: Some(IdempotencyScopeKind::StageExecution),
        }),
        base_payload,
    );

    // Assert
    assert_eq!(
        eip1193_on_pq,
        Err(WalletCompositionRefusal::NamespaceUnsupportedByMember {
            member_id: WalletIdentifier::Eip1193,
            namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        eip1193_with_wc_plan,
        Err(WalletCompositionRefusal::PlanSessionFormMemberMismatch {
            declared_member: WalletIdentifier::Eip1193,
            plan_session_form: WalletSessionFormDescriptor::WalletConnectBaseEip712,
        })
    );
    assert_eq!(
        wc_with_eip1193_plan,
        Err(WalletCompositionRefusal::PlanSessionFormMemberMismatch {
            declared_member: WalletIdentifier::WalletConnect,
            plan_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
        })
    );
} // refuses_unsupported_member_namespace_and_plan_session_member_mismatch

/// Covers: IC-05@v3, IW-07@v3, BRANCH-OPERATION-UNACCEPTED-OR-INPUT-MISMATCH@v3
/// Contract: accept_wallet_forms refuses operations absent from declaration.accepted_operations() and refuses input_forms.operation disagreeing with plan_params.operation().
/// Arrange: (1) inspect-only declaration with SignExplicitNonceIntent plan; (2) SignExplicitNonceIntent plan with InspectActiveSession input_forms; (3) InspectActiveSession plan with SignExplicitNonceIntent input_forms.
/// Act: invoke accept_wallet_forms on each of the three configurations.
/// Assert: returns OperationNotAcceptedByMember for the undeclared operation and InputOperationMismatch in both mismatch directions.
#[test]
fn refuses_unaccepted_operation_and_input_operation_mismatch() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let inspect_only_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([WalletOperationKind::InspectActiveSession])),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let sign_params = build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides::default());
    let inspect_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            expected_signing_request_form: Some(None),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });
    let sign_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides::default());
    let inspect_payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            signing_request_form: Some(None),
            ..WalletInputFormsOverrides::default()
        })),
    });

    // Act
    let unaccepted = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(inspect_only_decl),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        sign_payload,
    );
    let plan_sign_input_inspect = accept_wallet_forms(&deps, sign_params, inspect_payload);
    let plan_inspect_input_sign = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            plan_params: Some(inspect_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        sign_payload,
    );

    // Assert
    assert_eq!(
        unaccepted,
        Err(WalletCompositionRefusal::OperationNotAcceptedByMember {
            member_id: WalletIdentifier::Eip1193,
            operation: WalletOperationKind::SignExplicitNonceIntent,
        })
    );
    assert_eq!(
        plan_sign_input_inspect,
        Err(WalletCompositionRefusal::InputOperationMismatch {
            expected_operation: WalletOperationKind::SignExplicitNonceIntent,
            actual_operation: WalletOperationKind::InspectActiveSession,
        })
    );
    assert_eq!(
        plan_inspect_input_sign,
        Err(WalletCompositionRefusal::InputOperationMismatch {
            expected_operation: WalletOperationKind::InspectActiveSession,
            actual_operation: WalletOperationKind::SignExplicitNonceIntent,
        })
    );
} // refuses_unaccepted_operation_and_input_operation_mismatch

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-HOLDER-ACCESS-SCOPE-OR-CALL-BOUNDS-EXCEEDED@v3
/// Contract: accept_wallet_forms enforces holder-scoped least-authority WalletAccessScope containment across chains, accounts, contracts, and actions, and refuses plan WalletCallBounds exceeding member deadline, RPC ceiling, or retry ceilings.
/// Arrange: default Eip1193 declaration paired separately with stage plans exceeding chain, account, target contract, action, signing deadline, RPC response ceiling, and transient retries.
/// Act: invoke accept_wallet_forms on each out-of-scope or out-of-bounds plan.
/// Assert: each violation returns its exact typed WalletCompositionRefusal variant preserving the offending chain, account, contract, action, or bounds.
#[test]
fn refuses_holder_access_scope_and_call_bounds_violations() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides::default());
    let base_decl = build_wallet_member_declaration(
        WalletMemberDeclarationConstructorParamsOverrides::default(),
    );

    let other_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(84_532),
    });
    let other_chain_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            target_chain_id: Some(other_chain.clone()),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });

    let other_account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: None,
        principal: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(
                build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                    bytes: Some([0xAB_u8; EVM_PRINCIPAL_ID_BYTES]),
                }),
            )),
        })),
    });
    let other_account_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            expected_signer_account: Some(other_account.clone()),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });

    let other_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x77_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let other_contract_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            allowed_target_contracts: Some(BTreeSet::from([other_contract.clone()])),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });

    let other_action_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            allowed_actions: Some(BTreeSet::from([IntentActionKind::Deliver])),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });

    let member_bounds = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(15_000),
        max_rpc_response_bytes: Some(8_192),
        max_transient_retries: Some(1),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let bounded_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            call_bounds: Some(member_bounds),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let deadline_bounds = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(15_001),
        max_rpc_response_bytes: Some(8_192),
        max_transient_retries: Some(1),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let rpc_bounds = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(15_000),
        max_rpc_response_bytes: Some(8_193),
        max_transient_retries: Some(1),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let retry_bounds = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(15_000),
        max_rpc_response_bytes: Some(8_192),
        max_transient_retries: Some(2),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });

    // Act
    let chain_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(base_decl.clone()),
            plan_params: Some(other_chain_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        payload,
    );
    let account_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(base_decl.clone()),
            plan_params: Some(other_account_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        payload,
    );
    let contract_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(base_decl.clone()),
            plan_params: Some(other_contract_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        payload,
    );
    let action_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(base_decl),
            plan_params: Some(other_action_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        payload,
    );
    let bounds_results: Vec<_> = [deadline_bounds, rpc_bounds, retry_bounds]
        .into_iter()
        .map(|exceeding_bounds| {
            let exceeding_plan =
                build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
                    call_bounds: Some(exceeding_bounds),
                    ..WalletStagePlanParamsConstructorParamsOverrides::default()
                });
            let res = accept_wallet_forms(
                &deps,
                build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
                    declaration: Some(bounded_decl.clone()),
                    plan_params: Some(exceeding_plan),
                    ..AcceptWalletFormsParamsOverrides::default()
                }),
                payload,
            );
            (exceeding_bounds, res)
        })
        .collect();

    // Assert
    assert_eq!(
        chain_res,
        Err(WalletCompositionRefusal::ChainOutsideMemberScope {
            member_id: WalletIdentifier::Eip1193,
            chain_id: Box::new(other_chain),
        })
    );
    assert_eq!(
        account_res,
        Err(WalletCompositionRefusal::AccountOutsideMemberScope {
            member_id: WalletIdentifier::Eip1193,
            account: Box::new(other_account),
        })
    );
    assert_eq!(
        contract_res,
        Err(WalletCompositionRefusal::TargetContractOutsideMemberScope {
            member_id: WalletIdentifier::Eip1193,
            contract: Box::new(other_contract),
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        action_res,
        Err(WalletCompositionRefusal::ActionOutsideMemberScope {
            member_id: WalletIdentifier::Eip1193,
            action_kind: IntentActionKind::Deliver,
        })
    );
    for (exceeding_bounds, res) in bounds_results {
        assert_eq!(
            res,
            Err(
                WalletCompositionRefusal::PlanCallBoundsExceedMemberCeiling {
                    plan_bounds: Box::new(exceeding_bounds),
                    member_bounds: Box::new(member_bounds),
                }
            )
        );
    }
} // refuses_holder_access_scope_and_call_bounds_violations
