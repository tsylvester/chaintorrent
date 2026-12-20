//! Reusable `test-support` builders for `Verified*` contract/scope sets, `ValidatedWalletAccessScopeParams`, and `WalletAccessScope`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind,
};

use super::interface::WalletIdentifier;
use super::interface_account_scope::{
    Caip10AccountId, Eip155Caip10AccountId, ValidatedWalletAccessScopeParams,
    ValidatedWalletChainScope, VerifiedChainPqContractSet,
    VerifiedChainPqContractSetConstructorParams, VerifiedDualChainContractSet,
    VerifiedDualChainContractSetConstructorParams, VerifiedEip155AccountSet,
    VerifiedEip155AccountSetConstructorParams, VerifiedEvmContractSet,
    VerifiedEvmContractSetConstructorParams, VerifiedWalletConnectScope,
    VerifiedWalletConnectScopeConstructorParams, WalletAccessScope,
    WalletAccessScopeConstructorParams,
};
use super::mock::{
    Caip10AccountIdConstructorParamsOverrides, ChainPqCaip10AccountIdConstructorParamsOverrides,
    DEFAULT_CHAIN_PQ_CONTRACT_BYTE, DEFAULT_EVM_CONTRACT_BYTE,
    Eip155Caip10AccountIdConstructorParamsOverrides, build_caip10_account_id,
    build_chain_pq_caip10_account_id, build_eip155_caip10_account_id,
};

/// Optional field overrides for [`build_verified_eip155_account_set_constructor_params`] and [`build_verified_eip155_account_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedEip155AccountSetConstructorParamsOverrides {
    /// Optional replacement non-empty `Base` `eip155` signer account set.
    pub accounts: Option<BTreeSet<Eip155Caip10AccountId>>,
}

/// Builds valid [`VerifiedEip155AccountSetConstructorParams`].
pub fn build_verified_eip155_account_set_constructor_params(
    overrides: VerifiedEip155AccountSetConstructorParamsOverrides,
) -> VerifiedEip155AccountSetConstructorParams {
    let accounts = overrides.accounts.unwrap_or_else(|| {
        BTreeSet::from([build_eip155_caip10_account_id(
            Eip155Caip10AccountIdConstructorParamsOverrides::default(),
        )])
    });
    VerifiedEip155AccountSetConstructorParams { accounts }
}

/// Builds a valid real [`VerifiedEip155AccountSet`] via [`VerifiedEip155AccountSet::try_new`].
pub fn build_verified_eip155_account_set(
    overrides: VerifiedEip155AccountSetConstructorParamsOverrides,
) -> VerifiedEip155AccountSet {
    VerifiedEip155AccountSet::try_new(build_verified_eip155_account_set_constructor_params(
        overrides,
    ))
    .expect("built VerifiedEip155AccountSet satisfies Eip155 account and chain bounds")
}

/// Optional field overrides for [`build_verified_evm_contract_set_constructor_params`] and [`build_verified_evm_contract_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedEvmContractSetConstructorParamsOverrides {
    /// Optional replacement non-empty `EvmBytes20` contract set.
    pub contracts: Option<BTreeSet<PrincipalId>>,
}

/// Builds valid [`VerifiedEvmContractSetConstructorParams`].
pub fn build_verified_evm_contract_set_constructor_params(
    overrides: VerifiedEvmContractSetConstructorParamsOverrides,
) -> VerifiedEvmContractSetConstructorParams {
    let contracts = overrides.contracts.unwrap_or_else(|| {
        BTreeSet::from([build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(
                build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                    bytes: Some([DEFAULT_EVM_CONTRACT_BYTE; EVM_PRINCIPAL_ID_BYTES]),
                }),
            )),
        })])
    });
    VerifiedEvmContractSetConstructorParams { contracts }
}

/// Builds a valid real [`VerifiedEvmContractSet`] via [`VerifiedEvmContractSet::try_new`].
pub fn build_verified_evm_contract_set(
    overrides: VerifiedEvmContractSetConstructorParamsOverrides,
) -> VerifiedEvmContractSet {
    VerifiedEvmContractSet::try_new(build_verified_evm_contract_set_constructor_params(
        overrides,
    ))
    .expect("built VerifiedEvmContractSet satisfies EvmBytes20 bounds")
}

/// Optional field overrides for [`build_verified_chain_pq_contract_set_constructor_params`] and [`build_verified_chain_pq_contract_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedChainPqContractSetConstructorParamsOverrides {
    /// Optional replacement non-empty `ProtocolBytes64` contract set.
    pub contracts: Option<BTreeSet<PrincipalId>>,
}

/// Builds valid [`VerifiedChainPqContractSetConstructorParams`].
pub fn build_verified_chain_pq_contract_set_constructor_params(
    overrides: VerifiedChainPqContractSetConstructorParamsOverrides,
) -> VerifiedChainPqContractSetConstructorParams {
    let contracts = overrides.contracts.unwrap_or_else(|| {
        BTreeSet::from([build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(PrincipalIdView::ProtocolBytes64(
                build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                    bytes: Some([DEFAULT_CHAIN_PQ_CONTRACT_BYTE; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        })])
    });
    VerifiedChainPqContractSetConstructorParams { contracts }
}

/// Builds a valid real [`VerifiedChainPqContractSet`] via [`VerifiedChainPqContractSet::try_new`].
pub fn build_verified_chain_pq_contract_set(
    overrides: VerifiedChainPqContractSetConstructorParamsOverrides,
) -> VerifiedChainPqContractSet {
    VerifiedChainPqContractSet::try_new(build_verified_chain_pq_contract_set_constructor_params(
        overrides,
    ))
    .expect("built VerifiedChainPqContractSet satisfies ProtocolBytes64 bounds")
}

/// Optional field overrides for [`build_verified_dual_chain_contract_set_constructor_params`] and [`build_verified_dual_chain_contract_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedDualChainContractSetConstructorParamsOverrides {
    /// Optional replacement non-empty `EvmBytes20` contract set.
    pub base_contracts: Option<BTreeSet<PrincipalId>>,
    /// Optional replacement non-empty `ProtocolBytes64` contract set.
    pub chain_pq_contracts: Option<BTreeSet<PrincipalId>>,
}

/// Builds valid [`VerifiedDualChainContractSetConstructorParams`].
pub fn build_verified_dual_chain_contract_set_constructor_params(
    overrides: VerifiedDualChainContractSetConstructorParamsOverrides,
) -> VerifiedDualChainContractSetConstructorParams {
    let base_contracts = overrides.base_contracts.unwrap_or_else(|| {
        build_verified_evm_contract_set(VerifiedEvmContractSetConstructorParamsOverrides::default())
            .contracts()
            .clone()
    });
    let chain_pq_contracts = overrides.chain_pq_contracts.unwrap_or_else(|| {
        build_verified_chain_pq_contract_set(
            VerifiedChainPqContractSetConstructorParamsOverrides::default(),
        )
        .contracts()
        .clone()
    });
    VerifiedDualChainContractSetConstructorParams {
        base_contracts,
        chain_pq_contracts,
    }
}

/// Builds a valid real [`VerifiedDualChainContractSet`] via [`VerifiedDualChainContractSet::try_new`].
pub fn build_verified_dual_chain_contract_set(
    overrides: VerifiedDualChainContractSetConstructorParamsOverrides,
) -> VerifiedDualChainContractSet {
    VerifiedDualChainContractSet::try_new(
        build_verified_dual_chain_contract_set_constructor_params(overrides),
    )
    .expect("built VerifiedDualChainContractSet satisfies dual-chain contract bounds")
}

/// Optional field overrides for [`build_verified_wallet_connect_scope_constructor_params`] and [`build_verified_wallet_connect_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedWalletConnectScopeConstructorParamsOverrides {
    /// Optional replacement allowed `CAIP-2` chain set.
    pub allowed_chains: Option<BTreeSet<Caip2ChainId>>,
    /// Optional replacement allowed `CAIP-10` account set.
    pub allowed_accounts: Option<BTreeSet<Caip10AccountId>>,
    /// Optional replacement allowed target contract set.
    pub allowed_contracts: Option<BTreeSet<PrincipalId>>,
}

/// Builds valid [`VerifiedWalletConnectScopeConstructorParams`] defaulting to dual `Base` + `Chain_PQ` coverage.
pub fn build_verified_wallet_connect_scope_constructor_params(
    overrides: VerifiedWalletConnectScopeConstructorParamsOverrides,
) -> VerifiedWalletConnectScopeConstructorParams {
    let base_account =
        build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides::default());
    let pq_account = build_chain_pq_caip10_account_id(
        ChainPqCaip10AccountIdConstructorParamsOverrides::default(),
    )
    .into_caip10_account_id();
    let allowed_chains = overrides.allowed_chains.unwrap_or_else(|| {
        BTreeSet::from([
            base_account.chain_id().clone(),
            pq_account.chain_id().clone(),
        ])
    });
    let allowed_accounts = overrides
        .allowed_accounts
        .unwrap_or_else(|| BTreeSet::from([base_account, pq_account]));
    let allowed_contracts = overrides.allowed_contracts.unwrap_or_else(|| {
        let mut set = BTreeSet::new();
        for chain in &allowed_chains {
            match chain.namespace() {
                Caip2ChainNamespace::Eip155 => {
                    set.insert(build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                        view: Some(PrincipalIdView::EvmBytes20(
                            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                                bytes: Some([DEFAULT_EVM_CONTRACT_BYTE; EVM_PRINCIPAL_ID_BYTES]),
                            }),
                        )),
                    }));
                }
                Caip2ChainNamespace::ChainPq => {
                    set.insert(build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        view: Some(PrincipalIdView::ProtocolBytes64(
                            build_protocol_bytes64_principal_view(
                                ProtocolBytes64PrincipalViewOverrides {
                                    bytes: Some(
                                        [DEFAULT_CHAIN_PQ_CONTRACT_BYTE; BYTES64_IDENTIFIER_BYTES],
                                    ),
                                },
                            ),
                        )),
                    }));
                }
            }
        }
        set
    });
    VerifiedWalletConnectScopeConstructorParams {
        allowed_chains,
        allowed_accounts,
        allowed_contracts,
    }
}

/// Builds a valid real [`VerifiedWalletConnectScope`] via [`VerifiedWalletConnectScope::try_new`].
pub fn build_verified_wallet_connect_scope(
    overrides: VerifiedWalletConnectScopeConstructorParamsOverrides,
) -> VerifiedWalletConnectScope {
    VerifiedWalletConnectScope::try_new(build_verified_wallet_connect_scope_constructor_params(
        overrides,
    ))
    .expect("built VerifiedWalletConnectScope satisfies scope coherence invariants")
}

/// Optional field overrides for [`build_validated_wallet_access_scope_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedWalletAccessScopeParamsOverrides {
    /// Optional replacement [`ValidatedWalletChainScope`].
    pub chain_scope: Option<ValidatedWalletChainScope>,
    /// Optional replacement mandatory primary action.
    pub primary_action: Option<IntentActionKind>,
    /// Optional replacement additional action set.
    pub additional_actions: Option<BTreeSet<IntentActionKind>>,
}

/// Builds valid [`ValidatedWalletAccessScopeParams`] defaulting to `Eip1193Base`.
pub fn build_validated_wallet_access_scope_params(
    overrides: ValidatedWalletAccessScopeParamsOverrides,
) -> ValidatedWalletAccessScopeParams {
    ValidatedWalletAccessScopeParams {
        chain_scope: overrides.chain_scope.unwrap_or_else(|| {
            ValidatedWalletChainScope::Eip1193Base {
                accounts: build_verified_eip155_account_set(
                    VerifiedEip155AccountSetConstructorParamsOverrides::default(),
                ),
                contracts: build_verified_evm_contract_set(
                    VerifiedEvmContractSetConstructorParamsOverrides::default(),
                ),
            }
        }),
        primary_action: overrides.primary_action.unwrap_or(IntentActionKind::Lock),
        additional_actions: overrides.additional_actions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_wallet_access_scope_constructor_params`] and [`build_wallet_access_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletAccessScopeConstructorParamsOverrides {
    /// Optional replacement external wallet member.
    pub wallet_identifier: Option<WalletIdentifier>,
    /// Optional replacement allowed `CAIP-2` chain set.
    pub allowed_chains: Option<BTreeSet<Caip2ChainId>>,
    /// Optional replacement allowed `CAIP-10` signer account set.
    pub allowed_accounts: Option<BTreeSet<Caip10AccountId>>,
    /// Optional replacement allowed target contract set.
    pub allowed_contracts: Option<BTreeSet<PrincipalId>>,
    /// Optional replacement allowed action set.
    pub allowed_actions: Option<BTreeSet<IntentActionKind>>,
}

/// Builds valid [`WalletAccessScopeConstructorParams`], aligning defaults with `wallet_identifier`.
pub fn build_wallet_access_scope_constructor_params(
    overrides: WalletAccessScopeConstructorParamsOverrides,
) -> WalletAccessScopeConstructorParams {
    let wallet_identifier = overrides
        .wallet_identifier
        .unwrap_or(WalletIdentifier::Eip1193);
    let default_account =
        build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides::default());
    let allowed_chains = overrides
        .allowed_chains
        .unwrap_or_else(|| BTreeSet::from([default_account.chain_id().clone()]));
    let allowed_accounts = overrides.allowed_accounts.unwrap_or_else(|| {
        allowed_chains
            .iter()
            .map(|chain| {
                build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
                    chain_id: Some(chain.clone()),
                    principal: None,
                })
            })
            .collect()
    });
    let allowed_contracts = overrides.allowed_contracts.unwrap_or_else(|| {
        let mut set = BTreeSet::new();
        for chain in &allowed_chains {
            match chain.namespace() {
                Caip2ChainNamespace::Eip155 => {
                    set.insert(build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                        view: Some(PrincipalIdView::EvmBytes20(
                            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                                bytes: Some([DEFAULT_EVM_CONTRACT_BYTE; EVM_PRINCIPAL_ID_BYTES]),
                            }),
                        )),
                    }));
                }
                Caip2ChainNamespace::ChainPq => {
                    set.insert(build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        view: Some(PrincipalIdView::ProtocolBytes64(
                            build_protocol_bytes64_principal_view(
                                ProtocolBytes64PrincipalViewOverrides {
                                    bytes: Some(
                                        [DEFAULT_CHAIN_PQ_CONTRACT_BYTE; BYTES64_IDENTIFIER_BYTES],
                                    ),
                                },
                            ),
                        )),
                    }));
                }
            }
        }
        set
    });
    let allowed_actions = overrides
        .allowed_actions
        .unwrap_or_else(|| BTreeSet::from([IntentActionKind::Lock]));
    WalletAccessScopeConstructorParams {
        wallet_identifier,
        allowed_chains,
        allowed_accounts,
        allowed_contracts,
        allowed_actions,
    }
}

/// Builds a valid real [`WalletAccessScope`] via [`WalletAccessScope::try_new`].
pub fn build_wallet_access_scope(
    overrides: WalletAccessScopeConstructorParamsOverrides,
) -> WalletAccessScope {
    WalletAccessScope::try_new(build_wallet_access_scope_constructor_params(overrides))
        .expect("built WalletAccessScopeConstructorParams satisfy WalletAccessScope invariants")
}
