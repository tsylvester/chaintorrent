//! Unit tests for `WalletAccessScope`, `Verified*` scope wrappers, and `WalletExecutionContext`.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};

use super::{
    Caip10AccountIdConstructorParamsOverrides, Eip155Caip10AccountIdConstructorParamsOverrides,
    MAX_WALLET_ALLOWED_ACCOUNTS, MAX_WALLET_ALLOWED_CHAINS, MAX_WALLET_ALLOWED_CONTRACTS,
    ValidatedWalletAccessScopeParamsOverrides, ValidatedWalletExecutionContextParamsOverrides,
    VerifiedDualChainContractSet, VerifiedDualChainContractSetConstructorParamsOverrides,
    VerifiedEip155AccountSet, VerifiedEip155AccountSetConstructorParamsOverrides,
    WalletAccessScope, WalletAccessScopeConstructorParamsOverrides, WalletDeclarationDomain,
    WalletDeclarationError, WalletExecutionContext,
    WalletExecutionContextConstructorParamsOverrides, WalletIdentifier,
    WalletRequiredDeclarationSet, build_caip10_account_id, build_eip155_caip10_account_id,
    build_validated_wallet_access_scope_params, build_validated_wallet_execution_context_params,
    build_verified_dual_chain_contract_set_constructor_params,
    build_verified_eip155_account_set_constructor_params, build_wallet_access_scope,
    build_wallet_access_scope_constructor_params, build_wallet_execution_context,
    build_wallet_execution_context_constructor_params,
};

/// Covers: IW-07, BS32, BRANCH-SCOPE-EMPTY-OR-OVERSIZED-SET-REFUSED, BRANCH-SCOPE-MEMBER-NAMESPACE-REFUSED, BRANCH-SCOPE-ACCOUNT-OR-CONTRACT-UNCOVERED, BRANCH-SCOPE-VALID-AND-SUBSCOPE-CHECK
/// Contract: WalletAccessScope refuses empty/oversized sets, Eip1193+ChainPq, orphaned accounts, and uncovered contract forms, constructs infallibly via from_validated, and enforces subset containment.
/// Arrange: empty/oversized scope params, Eip1193+ChainPq scope, orphaned account scope, uncovered contract scope, and wide vs narrow valid scopes.
/// Act: evaluate WalletAccessScope::try_new, from_validated, admits_*, and contains_subscope.
/// Assert: every invalid case returns its exact typed error; valid wide scope contains narrow subscope while narrow rejects widening.
#[test]
fn access_scope_enforces_bounds_namespace_coherence_and_subscope_containment() {
    // Arrange
    let empty_chains =
        build_wallet_access_scope_constructor_params(WalletAccessScopeConstructorParamsOverrides {
            allowed_chains: Some(BTreeSet::new()),
            ..WalletAccessScopeConstructorParamsOverrides::default()
        });
    let too_many_chains: BTreeSet<_> = (1_u64..=9_u64)
        .map(|id| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(id),
            })
        })
        .collect();
    let oversized_chains =
        build_wallet_access_scope_constructor_params(WalletAccessScopeConstructorParamsOverrides {
            allowed_chains: Some(too_many_chains),
            ..WalletAccessScopeConstructorParamsOverrides::default()
        });
    let too_many_accounts: BTreeSet<_> = (1_u8..=17_u8)
        .map(|b| {
            build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
                chain_id: None,
                address_bytes: Some([b; EVM_PRINCIPAL_ID_BYTES]),
            })
            .into_caip10_account_id()
        })
        .collect();
    let oversized_accounts =
        build_wallet_access_scope_constructor_params(WalletAccessScopeConstructorParamsOverrides {
            allowed_accounts: Some(too_many_accounts),
            ..WalletAccessScopeConstructorParamsOverrides::default()
        });
    let too_many_contracts: BTreeSet<_> = (1_u8..=33_u8)
        .map(|b| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some([b; EVM_PRINCIPAL_ID_BYTES]),
                    }),
                )),
            })
        })
        .collect();
    let oversized_contracts =
        build_wallet_access_scope_constructor_params(WalletAccessScopeConstructorParamsOverrides {
            allowed_contracts: Some(too_many_contracts),
            ..WalletAccessScopeConstructorParamsOverrides::default()
        });
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(pq_chain.clone()),
        principal: None,
    });
    let pq_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let eip1193_pq =
        build_wallet_access_scope_constructor_params(WalletAccessScopeConstructorParamsOverrides {
            wallet_identifier: Some(WalletIdentifier::Eip1193),
            allowed_chains: Some(BTreeSet::from([pq_chain.clone()])),
            allowed_accounts: Some(BTreeSet::from([pq_account.clone()])),
            allowed_contracts: Some(BTreeSet::from([pq_contract.clone()])),
            allowed_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
        });
    let orphan_account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(build_caip2_chain_id(
            Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(1),
            },
        )),
        principal: None,
    });
    let orphaned_scope =
        build_wallet_access_scope_constructor_params(WalletAccessScopeConstructorParamsOverrides {
            allowed_accounts: Some(BTreeSet::from([orphan_account.clone()])),
            ..WalletAccessScopeConstructorParamsOverrides::default()
        });
    let uncovered_contract =
        build_wallet_access_scope_constructor_params(WalletAccessScopeConstructorParamsOverrides {
            allowed_contracts: Some(BTreeSet::from([pq_contract.clone()])),
            ..WalletAccessScopeConstructorParamsOverrides::default()
        });
    let empty_eip155_set_params = build_verified_eip155_account_set_constructor_params(
        VerifiedEip155AccountSetConstructorParamsOverrides {
            accounts: Some(BTreeSet::new()),
        },
    );
    let oversized_dual_contracts_params = build_verified_dual_chain_contract_set_constructor_params(
        VerifiedDualChainContractSetConstructorParamsOverrides {
            base_contracts: Some(
                (1_u8..=32_u8)
                    .map(|b| {
                        build_principal_id(PrincipalIdConstructorParamsOverrides {
                            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            view: Some(PrincipalIdView::EvmBytes20(
                                build_evm_bytes20_principal_view(
                                    EvmBytes20PrincipalViewOverrides {
                                        bytes: Some([b; EVM_PRINCIPAL_ID_BYTES]),
                                    },
                                ),
                            )),
                        })
                    })
                    .collect(),
            ),
            chain_pq_contracts: None,
        },
    );
    let narrow = WalletAccessScope::from_validated(build_validated_wallet_access_scope_params(
        ValidatedWalletAccessScopeParamsOverrides::default(),
    ));
    let wide = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        allowed_actions: Some(BTreeSet::from([
            IntentActionKind::Lock,
            IntentActionKind::Deliver,
        ])),
        ..WalletAccessScopeConstructorParamsOverrides::default()
    });
    let refusal_cases = [
        (
            "empty_chains",
            empty_chains,
            WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AllowedChains,
            },
        ),
        (
            "oversized_chains",
            oversized_chains,
            WalletDeclarationError::ScopeCollectionExceedsMaximum {
                domain: WalletDeclarationDomain::RequiredDeclarationSet,
                max_items: MAX_WALLET_ALLOWED_CHAINS,
                actual_items: 9,
            },
        ),
        (
            "oversized_accounts",
            oversized_accounts,
            WalletDeclarationError::ScopeCollectionExceedsMaximum {
                domain: WalletDeclarationDomain::RequiredDeclarationSet,
                max_items: MAX_WALLET_ALLOWED_ACCOUNTS,
                actual_items: 17,
            },
        ),
        (
            "oversized_contracts",
            oversized_contracts,
            WalletDeclarationError::ScopeCollectionExceedsMaximum {
                domain: WalletDeclarationDomain::RequiredDeclarationSet,
                max_items: MAX_WALLET_ALLOWED_CONTRACTS,
                actual_items: 33,
            },
        ),
        (
            "eip1193_pq",
            eip1193_pq,
            WalletDeclarationError::NamespaceUnsupportedByWalletMember {
                wallet_identifier: WalletIdentifier::Eip1193,
                namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "orphaned_scope",
            orphaned_scope,
            WalletDeclarationError::ScopeAccountOutsideAllowedChains {
                account: Box::new(orphan_account),
            },
        ),
        (
            "uncovered_contract",
            uncovered_contract,
            WalletDeclarationError::ScopeContractPrincipalFormUnsupported {
                contract_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(label, params, expected)| (label, WalletAccessScope::try_new(params), expected))
        .collect();
    let empty_eip155_res = VerifiedEip155AccountSet::try_new(empty_eip155_set_params);
    let oversized_dual_res = VerifiedDualChainContractSet::try_new(oversized_dual_contracts_params);

    // Assert
    for (label, outcome, expected) in refusal_outcomes {
        assert_eq!(outcome, Err(expected), "case {label}");
    }
    assert_eq!(
        empty_eip155_res,
        Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
            required_set: WalletRequiredDeclarationSet::AllowedAccounts,
        })
    );
    assert_eq!(
        oversized_dual_res,
        Err(WalletDeclarationError::ScopeCollectionExceedsMaximum {
            domain: WalletDeclarationDomain::RequiredDeclarationSet,
            max_items: MAX_WALLET_ALLOWED_CONTRACTS,
            actual_items: 33,
        })
    );
    let admitted_chain = narrow
        .allowed_chains()
        .iter()
        .next()
        .cloned()
        .unwrap_or(pq_chain.clone());
    let admitted_account = narrow
        .allowed_accounts()
        .iter()
        .next()
        .cloned()
        .unwrap_or(pq_account.clone());
    let admitted_contract = narrow
        .allowed_contracts()
        .iter()
        .next()
        .cloned()
        .unwrap_or(pq_contract.clone());
    assert!(narrow.admits_chain(&admitted_chain));
    assert!(!narrow.admits_chain(&pq_chain));
    assert!(narrow.admits_account(&admitted_account));
    assert!(!narrow.admits_account(&pq_account));
    assert!(narrow.admits_target_contract(&admitted_contract));
    assert!(!narrow.admits_target_contract(&pq_contract));
    assert!(narrow.admits_action(IntentActionKind::Lock));
    assert!(!narrow.admits_action(IntentActionKind::Deliver));
    assert!(wide.contains_subscope(&narrow));
    assert!(!narrow.contains_subscope(&wide));
} // access_scope_enforces_bounds_namespace_coherence_and_subscope_containment

/// Covers: IW-07, BRANCH-EXECUTION-CONTEXT-SAGA-RUN-KEY-REFUSED, BRANCH-EXECUTION-CONTEXT-ADMITTED-AND-INFALLIBLE
/// Contract: WalletExecutionContext::try_new refuses SagaRun scope keys while admitting narrowed execution keys identically to from_execution_key.
/// Arrange: SagaRun StageIdempotencyKey params, StageExecution params, and ValidatedWalletExecutionContextParams.
/// Act: invoke WalletExecutionContext::try_new on both keys and WalletExecutionContext::from_execution_key.
/// Assert: SagaRun returns Err(SagaRunScopeKeyRefused); StageExecution succeeds, matches infallible from_execution_key, and exposes exact execution_idempotency_key, stage_idempotency_key, and input_fingerprint.
#[test]
fn execution_context_refuses_saga_run_key_and_admits_narrowed_execution_key() {
    // Arrange
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let saga_params = build_wallet_execution_context_constructor_params(
        WalletExecutionContextConstructorParamsOverrides {
            idempotency_key: Some(saga_key),
            input_fingerprint: None,
        },
    );
    let validated_params = build_validated_wallet_execution_context_params(
        ValidatedWalletExecutionContextParamsOverrides::default(),
    );
    let valid_ctx =
        build_wallet_execution_context(WalletExecutionContextConstructorParamsOverrides::default());

    // Act
    let saga_outcome = WalletExecutionContext::try_new(saga_params);
    let infallible_ctx = WalletExecutionContext::from_execution_key(validated_params);

    // Assert
    assert_eq!(
        saga_outcome,
        Err(WalletDeclarationError::SagaRunScopeKeyRefused)
    );
    assert_eq!(valid_ctx, infallible_ctx);
    assert_eq!(
        valid_ctx.stage_idempotency_key(),
        valid_ctx
            .execution_idempotency_key()
            .into_stage_idempotency_key()
    );
    assert_eq!(
        valid_ctx.input_fingerprint(),
        validated_params.input_fingerprint
    );
} // execution_context_refuses_saga_run_key_and_admits_narrowed_execution_key
