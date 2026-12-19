//! Reusable `test-support` builders for holder-scoped least-authority [`ChainAccessScope`], narrowed `Base` / `Chain_PQ` scopes, and contract/alias-namespace allowlist witnesses.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ChainPqCaip2ChainId,
    ChainPqCaip2ChainIdConstructorParamsOverrides, Eip155Caip2ChainId,
    Eip155Caip2ChainIdConstructorParamsOverrides, build_caip2_chain_id,
    build_chain_pq_caip2_chain_id, build_eip155_caip2_chain_id,
};

use crate::ledger_views::ChainIdentifier;

use super::interface::{ChainOperation, NonArchiveChainOperation};
use super::interface_scope::{
    BaseChainAccessScope, ChainAccessScope, ChainAccessScopeConstructorParams,
    ChainContractTargetScope, ChainNamespaceTargetScope, ChainPqChainAccessScope,
    ValidatedChainAccessScopeParams, ValidatedChainContractBinding,
    ValidatedOperationsAndNamespaces, VerifiedAliasNamespaceAllowlist,
    VerifiedAliasNamespaceAllowlistConstructorParams, VerifiedBaseContractAllowlist,
    VerifiedBaseContractAllowlistConstructorParams, VerifiedChainPqContractAllowlist,
    VerifiedChainPqContractAllowlistConstructorParams,
};

pub(super) const DEFAULT_BASE_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_PQ_CHAIN_ID: u64 = 512_001;
pub(super) const DEFAULT_ALIAS_NAMESPACE: &str = "crates.io";

pub(super) fn build_evm_principal_with_fill(fill: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        })),
    })
}

pub(super) fn build_pq_principal_with_fill(fill: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [fill; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    })
}

pub(super) fn default_caip2_for_chain(chain: ChainIdentifier) -> Caip2ChainId {
    match chain {
        ChainIdentifier::Base => build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::Eip155),
            chain_id: Some(DEFAULT_BASE_CHAIN_ID),
        }),
        ChainIdentifier::ChainPq => build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::ChainPq),
            chain_id: Some(DEFAULT_PQ_CHAIN_ID),
        }),
    }
}

pub(super) fn default_eip155_caip2() -> Eip155Caip2ChainId {
    build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(DEFAULT_BASE_CHAIN_ID),
    })
}

pub(super) fn default_chain_pq_caip2() -> ChainPqCaip2ChainId {
    build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
        chain_id: Some(DEFAULT_PQ_CHAIN_ID),
    })
}

/// Optional field overrides for [`build_verified_base_contract_allowlist_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseContractAllowlistConstructorParamsOverrides {
    /// Optional replacement `20`-byte contract allowlist set.
    pub principals: Option<BTreeSet<PrincipalId>>,
}

/// Builds valid [`VerifiedBaseContractAllowlistConstructorParams`].
#[must_use]
pub fn build_verified_base_contract_allowlist_constructor_params(
    overrides: VerifiedBaseContractAllowlistConstructorParamsOverrides,
) -> VerifiedBaseContractAllowlistConstructorParams {
    VerifiedBaseContractAllowlistConstructorParams {
        principals: overrides
            .principals
            .unwrap_or_else(|| BTreeSet::from([build_evm_principal_with_fill(0x31_u8)])),
    }
}

/// Optional field overrides for [`build_verified_base_contract_allowlist`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseContractAllowlistOverrides {
    /// Optional replacement `20`-byte contract allowlist set.
    pub principals: Option<BTreeSet<PrincipalId>>,
}

/// Builds a validated [`VerifiedBaseContractAllowlist`].
#[must_use]
pub fn build_verified_base_contract_allowlist(
    overrides: VerifiedBaseContractAllowlistOverrides,
) -> VerifiedBaseContractAllowlist {
    VerifiedBaseContractAllowlist::try_new(
        build_verified_base_contract_allowlist_constructor_params(
            VerifiedBaseContractAllowlistConstructorParamsOverrides {
                principals: overrides.principals,
            },
        ),
    )
    .expect("built VerifiedBaseContractAllowlistConstructorParams satisfy Base invariants")
}

/// Optional field overrides for [`build_verified_chain_pq_contract_allowlist_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqContractAllowlistConstructorParamsOverrides {
    /// Optional replacement `64`-byte contract allowlist set.
    pub principals: Option<BTreeSet<PrincipalId>>,
}

/// Builds valid [`VerifiedChainPqContractAllowlistConstructorParams`].
#[must_use]
pub fn build_verified_chain_pq_contract_allowlist_constructor_params(
    overrides: VerifiedChainPqContractAllowlistConstructorParamsOverrides,
) -> VerifiedChainPqContractAllowlistConstructorParams {
    VerifiedChainPqContractAllowlistConstructorParams {
        principals: overrides
            .principals
            .unwrap_or_else(|| BTreeSet::from([build_pq_principal_with_fill(0x41_u8)])),
    }
}

/// Optional field overrides for [`build_verified_chain_pq_contract_allowlist`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqContractAllowlistOverrides {
    /// Optional replacement `64`-byte contract allowlist set.
    pub principals: Option<BTreeSet<PrincipalId>>,
}

/// Builds a validated [`VerifiedChainPqContractAllowlist`].
#[must_use]
pub fn build_verified_chain_pq_contract_allowlist(
    overrides: VerifiedChainPqContractAllowlistOverrides,
) -> VerifiedChainPqContractAllowlist {
    VerifiedChainPqContractAllowlist::try_new(
        build_verified_chain_pq_contract_allowlist_constructor_params(
            VerifiedChainPqContractAllowlistConstructorParamsOverrides {
                principals: overrides.principals,
            },
        ),
    )
    .expect("built VerifiedChainPqContractAllowlistConstructorParams satisfy Chain_PQ invariants")
}

/// Optional field overrides for [`build_verified_alias_namespace_allowlist_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedAliasNamespaceAllowlistConstructorParamsOverrides {
    /// Optional replacement printable-ASCII alias-namespace allowlist set.
    pub namespaces: Option<BTreeSet<String>>,
}

/// Builds valid [`VerifiedAliasNamespaceAllowlistConstructorParams`].
#[must_use]
pub fn build_verified_alias_namespace_allowlist_constructor_params(
    overrides: VerifiedAliasNamespaceAllowlistConstructorParamsOverrides,
) -> VerifiedAliasNamespaceAllowlistConstructorParams {
    VerifiedAliasNamespaceAllowlistConstructorParams {
        namespaces: overrides
            .namespaces
            .unwrap_or_else(|| BTreeSet::from([DEFAULT_ALIAS_NAMESPACE.to_owned()])),
    }
}

/// Optional field overrides for [`build_verified_alias_namespace_allowlist`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedAliasNamespaceAllowlistOverrides {
    /// Optional replacement printable-ASCII alias-namespace allowlist set.
    pub namespaces: Option<BTreeSet<String>>,
}

/// Builds a validated [`VerifiedAliasNamespaceAllowlist`].
#[must_use]
pub fn build_verified_alias_namespace_allowlist(
    overrides: VerifiedAliasNamespaceAllowlistOverrides,
) -> VerifiedAliasNamespaceAllowlist {
    VerifiedAliasNamespaceAllowlist::try_new(
        build_verified_alias_namespace_allowlist_constructor_params(
            VerifiedAliasNamespaceAllowlistConstructorParamsOverrides {
                namespaces: overrides.namespaces,
            },
        ),
    )
    .expect("built VerifiedAliasNamespaceAllowlistConstructorParams satisfy ASCII bounds")
}

/// Optional field overrides for [`build_chain_access_scope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAccessScopeConstructorParamsOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement permitted operation set.
    pub allowed_operations: Option<BTreeSet<ChainOperation>>,
    /// Optional replacement contract target scope.
    pub contract_scope: Option<ChainContractTargetScope>,
    /// Optional replacement alias-namespace target scope.
    pub namespace_scope: Option<ChainNamespaceTargetScope>,
    /// Optional replacement archive-history permission flag.
    pub permits_archive_history_reads: Option<bool>,
}

/// Builds chain-aligned valid [`ChainAccessScopeConstructorParams`].
#[must_use]
pub fn build_chain_access_scope_constructor_params(
    overrides: ChainAccessScopeConstructorParamsOverrides,
) -> ChainAccessScopeConstructorParams {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    let caip2_chain_id = overrides
        .caip2_chain_id
        .unwrap_or_else(|| default_caip2_for_chain(chain_identifier));
    let permits_archive_history_reads = overrides.permits_archive_history_reads.unwrap_or(true);
    let allowed_operations = overrides.allowed_operations.unwrap_or_else(|| {
        let mut ops = BTreeSet::from(ChainOperation::ALL);
        if !permits_archive_history_reads {
            ops.remove(&ChainOperation::RecoverArchiveEnvelope);
        }
        ops
    });
    ChainAccessScopeConstructorParams {
        chain_identifier,
        caip2_chain_id,
        allowed_operations,
        contract_scope: overrides
            .contract_scope
            .unwrap_or(ChainContractTargetScope::RegistryBoundDefaultsOnly),
        namespace_scope: overrides.namespace_scope.unwrap_or_else(|| {
            ChainNamespaceTargetScope::AllowlistedNamespaces(BTreeSet::from([
                DEFAULT_ALIAS_NAMESPACE.to_owned(),
            ]))
        }),
        permits_archive_history_reads,
    }
}

/// Optional field overrides for [`build_validated_chain_access_scope_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainAccessScopeParamsOverrides {
    /// Optional replacement chain-matched contract binding.
    pub contract_binding: Option<ValidatedChainContractBinding>,
    /// Optional replacement operation and alias-namespace authority bundle.
    pub operations_and_namespaces: Option<ValidatedOperationsAndNamespaces>,
}

/// Builds valid [`ValidatedChainAccessScopeParams`].
#[must_use]
pub fn build_validated_chain_access_scope_params(
    overrides: ValidatedChainAccessScopeParamsOverrides,
) -> ValidatedChainAccessScopeParams {
    ValidatedChainAccessScopeParams {
        contract_binding: overrides.contract_binding.unwrap_or_else(|| {
            ValidatedChainContractBinding::Base {
                caip2_chain_id: default_eip155_caip2(),
                allowlisted_contracts: None,
            }
        }),
        operations_and_namespaces: overrides.operations_and_namespaces.unwrap_or(
            ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
                primary_operation: NonArchiveChainOperation::EvaluateAuthorization,
                additional_operations: BTreeSet::new(),
            },
        ),
    }
}

/// Optional field overrides for [`build_chain_access_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAccessScopeOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement permitted operation set.
    pub allowed_operations: Option<BTreeSet<ChainOperation>>,
    /// Optional replacement contract target scope.
    pub contract_scope: Option<ChainContractTargetScope>,
    /// Optional replacement alias-namespace target scope.
    pub namespace_scope: Option<ChainNamespaceTargetScope>,
    /// Optional replacement archive-history permission flag.
    pub permits_archive_history_reads: Option<bool>,
}

/// Builds a validated [`ChainAccessScope`].
#[must_use]
pub fn build_chain_access_scope(overrides: ChainAccessScopeOverrides) -> ChainAccessScope {
    ChainAccessScope::try_new(build_chain_access_scope_constructor_params(
        ChainAccessScopeConstructorParamsOverrides {
            chain_identifier: overrides.chain_identifier,
            caip2_chain_id: overrides.caip2_chain_id,
            allowed_operations: overrides.allowed_operations,
            contract_scope: overrides.contract_scope,
            namespace_scope: overrides.namespace_scope,
            permits_archive_history_reads: overrides.permits_archive_history_reads,
        },
    ))
    .expect("built ChainAccessScopeConstructorParams satisfy ChainAccessScope invariants")
}

/// Optional field overrides for [`build_base_chain_access_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseChainAccessScopeOverrides {
    /// Optional replacement `eip155:<chain_id>` [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement permitted operation set.
    pub allowed_operations: Option<BTreeSet<ChainOperation>>,
    /// Optional replacement `20`-byte contract target scope.
    pub contract_scope: Option<ChainContractTargetScope>,
    /// Optional replacement alias-namespace target scope.
    pub namespace_scope: Option<ChainNamespaceTargetScope>,
    /// Optional replacement archive-history permission flag.
    pub permits_archive_history_reads: Option<bool>,
}

/// Builds a validated narrowed [`BaseChainAccessScope`].
#[must_use]
pub fn build_base_chain_access_scope(
    overrides: BaseChainAccessScopeOverrides,
) -> BaseChainAccessScope {
    let inner = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        caip2_chain_id: overrides.caip2_chain_id,
        allowed_operations: overrides.allowed_operations,
        contract_scope: overrides.contract_scope,
        namespace_scope: overrides.namespace_scope,
        permits_archive_history_reads: overrides.permits_archive_history_reads,
    });
    BaseChainAccessScope { inner }
}

/// Optional field overrides for [`build_chain_pq_chain_access_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqChainAccessScopeOverrides {
    /// Optional replacement `chainpq:<chain_id>` [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement permitted operation set.
    pub allowed_operations: Option<BTreeSet<ChainOperation>>,
    /// Optional replacement `64`-byte contract target scope.
    pub contract_scope: Option<ChainContractTargetScope>,
    /// Optional replacement alias-namespace target scope.
    pub namespace_scope: Option<ChainNamespaceTargetScope>,
    /// Optional replacement archive-history permission flag.
    pub permits_archive_history_reads: Option<bool>,
}

/// Builds a validated narrowed [`ChainPqChainAccessScope`].
#[must_use]
pub fn build_chain_pq_chain_access_scope(
    overrides: ChainPqChainAccessScopeOverrides,
) -> ChainPqChainAccessScope {
    let inner = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        caip2_chain_id: overrides.caip2_chain_id,
        allowed_operations: overrides.allowed_operations,
        contract_scope: overrides.contract_scope,
        namespace_scope: overrides.namespace_scope,
        permits_archive_history_reads: overrides.permits_archive_history_reads,
    });
    ChainPqChainAccessScope { inner }
}
