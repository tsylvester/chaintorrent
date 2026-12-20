//! Unit tests for `BRANCH-CLOSED-SET-ORDER` across parameterized closed sums and ordered records in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    ChainPqCaip2ChainIdConstructorParamsOverrides, Eip155Caip2ChainIdConstructorParamsOverrides,
    IntentActionKind, build_chain_pq_caip2_chain_id, build_eip155_caip2_chain_id,
};

use super::{
    Caip10AccountIdNarrowing, CanonicalWalletNamespaceProfile,
    ChainPqCaip10AccountIdConstructorParamsOverrides,
    Eip155Caip10AccountIdConstructorParamsOverrides, MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
    ValidatedWalletChainScope, VerifiedChainPqCallBoundsConstructorParamsOverrides,
    VerifiedChainPqContractSetConstructorParamsOverrides,
    VerifiedDualChainContractSetConstructorParamsOverrides,
    VerifiedEip155AccountSetConstructorParamsOverrides,
    VerifiedEvmContractSetConstructorParamsOverrides,
    VerifiedWalletConnectScopeConstructorParamsOverrides,
    WalletAccessScopeConstructorParamsOverrides, WalletCallBoundsConstructorParamsOverrides,
    WalletExecutionContextConstructorParamsOverrides, WalletIdentifier,
    build_chain_pq_caip10_account_id, build_eip155_caip10_account_id,
    build_verified_chain_pq_call_bounds, build_verified_chain_pq_contract_set,
    build_verified_dual_chain_contract_set, build_verified_eip155_account_set,
    build_verified_evm_contract_set, build_verified_wallet_connect_scope,
    build_wallet_access_scope, build_wallet_call_bounds, build_wallet_execution_context,
};

fn assert_strictly_ascending<T: Clone + Ord + std::fmt::Debug>(items: &[T]) {
    for pair in items.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let ordered: Vec<T> = items
        .iter()
        .cloned()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), items);
}

/// Covers: IW-07, BS32, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized sums (Caip10AccountIdNarrowing, ValidatedWalletChainScope, CanonicalWalletNamespaceProfile) and account/bounds/scope/context records order strictly by declared variant order and by every single-field difference.
/// Arrange: distinct-variant sequences and single-field-differing pairs across CAIP-10 accounts, narrowing sums, verified scope/bound wrappers, WalletCallBounds, WalletAccessScope, and WalletExecutionContext.
/// Act: evaluate Ord comparisons and BTreeSet ordering across each variant sequence and single-field pair.
/// Assert: every variant sequence is strictly ascending in declared order and every single-field pair orders strictly by that field.
#[test]
fn ordered_sums_and_scope_records_order_by_variant_and_single_field() {
    // Arrange
    let evm_chain_1 = build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(1),
    });
    let evm_chain_2 = build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(8_453),
    });
    let pq_chain_1 = build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
        chain_id: Some(100),
    });
    let pq_chain_2 = build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
        chain_id: Some(512_001),
    });
    let evm_c1_a1 =
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(evm_chain_1.clone()),
            address_bytes: Some([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
        });
    let evm_c1_a2 =
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(evm_chain_1),
            address_bytes: Some([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
        });
    let evm_c2_a1 =
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(evm_chain_2),
            address_bytes: Some([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
        });
    let pq_c1_a1 =
        build_chain_pq_caip10_account_id(ChainPqCaip10AccountIdConstructorParamsOverrides {
            chain_id: Some(pq_chain_1.clone()),
            address_bytes: Some([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
        });
    let pq_c1_a2 =
        build_chain_pq_caip10_account_id(ChainPqCaip10AccountIdConstructorParamsOverrides {
            chain_id: Some(pq_chain_1),
            address_bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
        });
    let pq_c2_a1 =
        build_chain_pq_caip10_account_id(ChainPqCaip10AccountIdConstructorParamsOverrides {
            chain_id: Some(pq_chain_2),
            address_bytes: Some([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
        });
    let narrowing_seq = [
        Caip10AccountIdNarrowing::Eip155(evm_c1_a1.clone()),
        Caip10AccountIdNarrowing::Eip155(evm_c1_a2.clone()),
        Caip10AccountIdNarrowing::Eip155(evm_c2_a1.clone()),
        Caip10AccountIdNarrowing::ChainPq(pq_c1_a1.clone()),
        Caip10AccountIdNarrowing::ChainPq(pq_c1_a2.clone()),
        Caip10AccountIdNarrowing::ChainPq(pq_c2_a1.clone()),
    ];
    let evm_contract_1 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x10_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let evm_contract_2 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x20_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let pq_contract_1 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x10_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let pq_contract_2 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x20_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let accts_1 =
        build_verified_eip155_account_set(VerifiedEip155AccountSetConstructorParamsOverrides {
            accounts: Some(BTreeSet::from([evm_c1_a1.clone()])),
        });
    let accts_2 =
        build_verified_eip155_account_set(VerifiedEip155AccountSetConstructorParamsOverrides {
            accounts: Some(BTreeSet::from([evm_c1_a2.clone()])),
        });
    let evm_cset_1 =
        build_verified_evm_contract_set(VerifiedEvmContractSetConstructorParamsOverrides {
            contracts: Some(BTreeSet::from([evm_contract_1.clone()])),
        });
    let evm_cset_2 =
        build_verified_evm_contract_set(VerifiedEvmContractSetConstructorParamsOverrides {
            contracts: Some(BTreeSet::from([evm_contract_2.clone()])),
        });
    let pq_cset_1 = build_verified_chain_pq_contract_set(
        VerifiedChainPqContractSetConstructorParamsOverrides {
            contracts: Some(BTreeSet::from([pq_contract_1.clone()])),
        },
    );
    let pq_cset_2 = build_verified_chain_pq_contract_set(
        VerifiedChainPqContractSetConstructorParamsOverrides {
            contracts: Some(BTreeSet::from([pq_contract_2.clone()])),
        },
    );
    let dual_cset_1 = build_verified_dual_chain_contract_set(
        VerifiedDualChainContractSetConstructorParamsOverrides {
            base_contracts: Some(BTreeSet::from([evm_contract_1.clone()])),
            chain_pq_contracts: Some(BTreeSet::from([pq_contract_1.clone()])),
        },
    );
    let dual_cset_2 = build_verified_dual_chain_contract_set(
        VerifiedDualChainContractSetConstructorParamsOverrides {
            base_contracts: Some(BTreeSet::from([evm_contract_1.clone()])),
            chain_pq_contracts: Some(BTreeSet::from([pq_contract_2])),
        },
    );
    let wc_scope_1 =
        build_verified_wallet_connect_scope(VerifiedWalletConnectScopeConstructorParamsOverrides {
            allowed_chains: Some(BTreeSet::from([evm_c1_a1
                .as_caip10_account_id()
                .chain_id()
                .clone()])),
            allowed_accounts: Some(BTreeSet::from([evm_c1_a1.clone().into_caip10_account_id()])),
            allowed_contracts: Some(BTreeSet::from([evm_contract_1.clone()])),
        });
    let wc_scope_2 =
        build_verified_wallet_connect_scope(VerifiedWalletConnectScopeConstructorParamsOverrides {
            allowed_chains: Some(BTreeSet::from([evm_c1_a1
                .as_caip10_account_id()
                .chain_id()
                .clone()])),
            allowed_accounts: Some(BTreeSet::from([evm_c1_a1.clone().into_caip10_account_id()])),
            allowed_contracts: Some(BTreeSet::from([evm_contract_2.clone()])),
        });
    let chain_scopes = [
        ValidatedWalletChainScope::Eip1193Base {
            accounts: accts_1.clone(),
            contracts: evm_cset_1.clone(),
        },
        ValidatedWalletChainScope::Eip1193Base {
            accounts: accts_1,
            contracts: evm_cset_2.clone(),
        },
        ValidatedWalletChainScope::Eip1193Base {
            accounts: accts_2,
            contracts: evm_cset_1.clone(),
        },
        ValidatedWalletChainScope::WalletConnectScoped(wc_scope_1),
        ValidatedWalletChainScope::WalletConnectScoped(wc_scope_2),
    ];
    let cb_base = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(10_000),
        max_rpc_response_bytes: Some(MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES),
        max_transient_retries: Some(1),
        initial_backoff_millis: Some(Some(200)),
        max_backoff_millis: Some(Some(1_000)),
    });
    let cb_f1 = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(20_000),
        max_rpc_response_bytes: Some(MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES),
        max_transient_retries: Some(1),
        initial_backoff_millis: Some(Some(200)),
        max_backoff_millis: Some(Some(1_000)),
    });
    let cb_f2 = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(10_000),
        max_rpc_response_bytes: Some(MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES + 1_024),
        max_transient_retries: Some(1),
        initial_backoff_millis: Some(Some(200)),
        max_backoff_millis: Some(Some(1_000)),
    });
    let cb_f3 = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(10_000),
        max_rpc_response_bytes: Some(MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES),
        max_transient_retries: Some(2),
        initial_backoff_millis: Some(Some(200)),
        max_backoff_millis: Some(Some(1_000)),
    });
    let cb_f4 = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(10_000),
        max_rpc_response_bytes: Some(MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES),
        max_transient_retries: Some(1),
        initial_backoff_millis: Some(Some(300)),
        max_backoff_millis: Some(Some(1_000)),
    });
    let cb_f5 = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(10_000),
        max_rpc_response_bytes: Some(MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES),
        max_transient_retries: Some(1),
        initial_backoff_millis: Some(Some(200)),
        max_backoff_millis: Some(Some(2_000)),
    });
    let pq_cb_1 =
        build_verified_chain_pq_call_bounds(VerifiedChainPqCallBoundsConstructorParamsOverrides {
            call_bounds: Some(cb_base),
        });
    let pq_cb_2 =
        build_verified_chain_pq_call_bounds(VerifiedChainPqCallBoundsConstructorParamsOverrides {
            call_bounds: Some(cb_f2),
        });
    let profiles = [
        CanonicalWalletNamespaceProfile::Eip1193BaseOnly {
            primary_account: evm_c1_a1.clone(),
            contracts: evm_cset_1.clone(),
            call_bounds: cb_base,
        },
        CanonicalWalletNamespaceProfile::Eip1193BaseOnly {
            primary_account: evm_c1_a1.clone(),
            contracts: evm_cset_1.clone(),
            call_bounds: cb_f1,
        },
        CanonicalWalletNamespaceProfile::Eip1193BaseOnly {
            primary_account: evm_c1_a1.clone(),
            contracts: evm_cset_2.clone(),
            call_bounds: cb_base,
        },
        CanonicalWalletNamespaceProfile::Eip1193BaseOnly {
            primary_account: evm_c1_a2.clone(),
            contracts: evm_cset_1.clone(),
            call_bounds: cb_base,
        },
        CanonicalWalletNamespaceProfile::WalletConnectBaseOnly {
            primary_account: evm_c1_a1.clone(),
            contracts: evm_cset_1.clone(),
            call_bounds: cb_base,
        },
        CanonicalWalletNamespaceProfile::WalletConnectBaseOnly {
            primary_account: evm_c1_a1.clone(),
            contracts: evm_cset_1.clone(),
            call_bounds: cb_f1,
        },
        CanonicalWalletNamespaceProfile::WalletConnectBaseOnly {
            primary_account: evm_c1_a1.clone(),
            contracts: evm_cset_2,
            call_bounds: cb_base,
        },
        CanonicalWalletNamespaceProfile::WalletConnectBaseOnly {
            primary_account: evm_c1_a2.clone(),
            contracts: evm_cset_1,
            call_bounds: cb_base,
        },
        CanonicalWalletNamespaceProfile::WalletConnectChainPqOnly {
            primary_account: pq_c1_a1.clone(),
            contracts: pq_cset_1.clone(),
            call_bounds: pq_cb_1,
        },
        CanonicalWalletNamespaceProfile::WalletConnectChainPqOnly {
            primary_account: pq_c1_a1.clone(),
            contracts: pq_cset_1.clone(),
            call_bounds: pq_cb_2,
        },
        CanonicalWalletNamespaceProfile::WalletConnectChainPqOnly {
            primary_account: pq_c1_a1.clone(),
            contracts: pq_cset_2,
            call_bounds: pq_cb_1,
        },
        CanonicalWalletNamespaceProfile::WalletConnectChainPqOnly {
            primary_account: pq_c1_a2.clone(),
            contracts: pq_cset_1,
            call_bounds: pq_cb_1,
        },
        CanonicalWalletNamespaceProfile::WalletConnectDualChain {
            base_account: Box::new(evm_c1_a1.clone()),
            chain_pq_account: Box::new(pq_c1_a1.clone()),
            contracts: dual_cset_1.clone(),
            call_bounds: pq_cb_1,
        },
        CanonicalWalletNamespaceProfile::WalletConnectDualChain {
            base_account: Box::new(evm_c1_a1.clone()),
            chain_pq_account: Box::new(pq_c1_a1.clone()),
            contracts: dual_cset_1.clone(),
            call_bounds: pq_cb_2,
        },
        CanonicalWalletNamespaceProfile::WalletConnectDualChain {
            base_account: Box::new(evm_c1_a1.clone()),
            chain_pq_account: Box::new(pq_c1_a1.clone()),
            contracts: dual_cset_2,
            call_bounds: pq_cb_1,
        },
        CanonicalWalletNamespaceProfile::WalletConnectDualChain {
            base_account: Box::new(evm_c1_a1.clone()),
            chain_pq_account: Box::new(pq_c1_a2),
            contracts: dual_cset_1.clone(),
            call_bounds: pq_cb_1,
        },
        CanonicalWalletNamespaceProfile::WalletConnectDualChain {
            base_account: Box::new(evm_c1_a2.clone()),
            chain_pq_account: Box::new(pq_c1_a1),
            contracts: dual_cset_1,
            call_bounds: pq_cb_1,
        },
    ];
    let chain_1 = evm_c1_a1.as_caip10_account_id().chain_id().clone();
    let chain_2 = evm_c2_a1.as_caip10_account_id().chain_id().clone();
    let both_chains = BTreeSet::from([chain_1.clone(), chain_2]);
    let acct_1 = evm_c1_a1.clone().into_caip10_account_id();
    let acct_2 = evm_c1_a2.clone().into_caip10_account_id();
    let scope_base = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::Eip1193),
        allowed_chains: Some(BTreeSet::from([chain_1.clone()])),
        allowed_accounts: Some(BTreeSet::from([acct_1.clone()])),
        allowed_contracts: Some(BTreeSet::from([evm_contract_1.clone()])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::Mint])),
    });
    let scope_member = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::WalletConnect),
        allowed_chains: Some(BTreeSet::from([chain_1.clone()])),
        allowed_accounts: Some(BTreeSet::from([acct_1.clone()])),
        allowed_contracts: Some(BTreeSet::from([evm_contract_1.clone()])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::Mint])),
    });
    let scope_chains = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::Eip1193),
        allowed_chains: Some(both_chains),
        allowed_accounts: Some(BTreeSet::from([acct_1.clone()])),
        allowed_contracts: Some(BTreeSet::from([evm_contract_1.clone()])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::Mint])),
    });
    let scope_accts = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::Eip1193),
        allowed_chains: Some(BTreeSet::from([chain_1.clone()])),
        allowed_accounts: Some(BTreeSet::from([acct_2])),
        allowed_contracts: Some(BTreeSet::from([evm_contract_1.clone()])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::Mint])),
    });
    let scope_contracts = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::Eip1193),
        allowed_chains: Some(BTreeSet::from([chain_1.clone()])),
        allowed_accounts: Some(BTreeSet::from([acct_1.clone()])),
        allowed_contracts: Some(BTreeSet::from([evm_contract_2])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::Mint])),
    });
    let scope_actions = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::Eip1193),
        allowed_chains: Some(BTreeSet::from([chain_1])),
        allowed_accounts: Some(BTreeSet::from([acct_1.clone()])),
        allowed_contracts: Some(BTreeSet::from([evm_contract_1])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
    });
    let fp_low = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let fp_high = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let key_low = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let key_high = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let ctx_base =
        build_wallet_execution_context(WalletExecutionContextConstructorParamsOverrides {
            idempotency_key: Some(key_low),
            input_fingerprint: Some(fp_low),
        });
    let ctx_key =
        build_wallet_execution_context(WalletExecutionContextConstructorParamsOverrides {
            idempotency_key: Some(key_high),
            input_fingerprint: Some(fp_low),
        });
    let ctx_fp = build_wallet_execution_context(WalletExecutionContextConstructorParamsOverrides {
        idempotency_key: Some(key_low),
        input_fingerprint: Some(fp_high),
    });

    // Act
    let caip10_c1_p1 = acct_1;
    let caip10_c1_p2 = evm_c1_a2.into_caip10_account_id();
    let caip10_c2_p1 = evm_c2_a1.into_caip10_account_id();

    // Assert
    assert_strictly_ascending(&narrowing_seq);
    assert_strictly_ascending(&chain_scopes);
    assert_strictly_ascending(&profiles);
    assert!(caip10_c1_p1 < caip10_c1_p2);
    assert!(caip10_c1_p1 < caip10_c2_p1);
    assert!(cb_base < cb_f1);
    assert!(cb_base < cb_f2);
    assert!(cb_base < cb_f3);
    assert!(cb_base < cb_f4);
    assert!(cb_base < cb_f5);
    assert!(scope_base < scope_member);
    assert!(scope_base < scope_chains);
    assert!(scope_base < scope_accts);
    assert!(scope_base < scope_contracts);
    assert!(scope_base < scope_actions);
    assert!(ctx_base < ctx_key);
    assert!(ctx_base < ctx_fp);
} // ordered_sums_and_scope_records_order_by_variant_and_single_field
