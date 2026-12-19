//! Least-authority contract and alias-namespace allowlist witnesses, [`ChainAccessScope`] boundary validation and infallible construction, chain narrowing, and subscope containment checks for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainIdNarrowing};

use crate::ledger_views::ChainIdentifier;

use super::interface::{
    ChainOperation, MAX_ALIAS_NAMESPACE_BYTES, MAX_SCOPE_ALLOWED_CONTRACTS,
    MAX_SCOPE_ALLOWED_NAMESPACES, MIN_ALIAS_NAMESPACE_BYTES,
};
use super::interface_error::{ChainDeclarationError, InternalUnitReturn};
use super::interface_scope::{
    BaseChainAccessScope, ChainAccessScope, ChainAccessScopeChainNarrowing,
    ChainAccessScopeConstructorParams, ChainAccessScopeTryNewReturn, ChainContractTargetScope,
    ChainNamespaceTargetScope, ChainPqChainAccessScope, ValidatedChainAccessScopeParams,
    ValidatedChainContractBinding, ValidatedOperationsAndNamespaces,
    VerifiedAliasNamespaceAllowlist, VerifiedAliasNamespaceAllowlistConstructorParams,
    VerifiedAliasNamespaceAllowlistTryNewReturn, VerifiedBaseContractAllowlist,
    VerifiedBaseContractAllowlistConstructorParams, VerifiedBaseContractAllowlistTryNewReturn,
    VerifiedChainPqContractAllowlist, VerifiedChainPqContractAllowlistConstructorParams,
    VerifiedChainPqContractAllowlistTryNewReturn,
};

pub(super) fn validate_contract_allowlist(
    principals: &BTreeSet<PrincipalId>,
    accepted_form: PrincipalIdFormDescriptor,
) -> InternalUnitReturn {
    if !(1..=MAX_SCOPE_ALLOWED_CONTRACTS).contains(&principals.len()) {
        return Err(ChainDeclarationError::ContractAllowlistCountOutOfBounds {
            actual_count: principals.len(),
            max_count: MAX_SCOPE_ALLOWED_CONTRACTS,
        });
    }
    for principal in principals {
        principal
            .decode_receipt(PrincipalIdReceiptParams { accepted_form })
            .map_err(ChainDeclarationError::DeploymentIdentity)?;
    }
    Ok(())
}

pub(super) fn validate_alias_namespace_allowlist(
    namespaces: &BTreeSet<String>,
) -> InternalUnitReturn {
    if !(1..=MAX_SCOPE_ALLOWED_NAMESPACES).contains(&namespaces.len()) {
        return Err(ChainDeclarationError::NamespaceAllowlistCountOutOfBounds {
            actual_count: namespaces.len(),
            max_count: MAX_SCOPE_ALLOWED_NAMESPACES,
        });
    }
    for namespace in namespaces {
        let len = namespace.len();
        if !(MIN_ALIAS_NAMESPACE_BYTES..=MAX_ALIAS_NAMESPACE_BYTES).contains(&len)
            || !namespace.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ChainDeclarationError::InvalidAliasNamespaceSpelling { byte_length: len });
        }
    }
    Ok(())
}

impl VerifiedBaseContractAllowlist {
    /// Validates `1..=MAX_SCOPE_ALLOWED_CONTRACTS` `20`-byte `EvmBytes20` contract principals (`LC-01`, `LC04`).
    pub fn try_new(
        params: VerifiedBaseContractAllowlistConstructorParams,
    ) -> VerifiedBaseContractAllowlistTryNewReturn {
        validate_contract_allowlist(&params.principals, PrincipalIdFormDescriptor::EvmBytes20)?;
        Ok(Self {
            principals: params.principals,
        })
    }

    /// Borrows the validated `20`-byte contract allowlist.
    #[must_use]
    pub const fn principals(&self) -> &BTreeSet<PrincipalId> {
        &self.principals
    }

    /// Consumes `self`, returning the validated `20`-byte contract allowlist.
    #[must_use]
    pub fn into_principals(self) -> BTreeSet<PrincipalId> {
        self.principals
    }
}

impl VerifiedChainPqContractAllowlist {
    /// Validates `1..=MAX_SCOPE_ALLOWED_CONTRACTS` `64`-byte `ProtocolBytes64` contract principals (`LC-01`, `LC04`).
    pub fn try_new(
        params: VerifiedChainPqContractAllowlistConstructorParams,
    ) -> VerifiedChainPqContractAllowlistTryNewReturn {
        validate_contract_allowlist(
            &params.principals,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        )?;
        Ok(Self {
            principals: params.principals,
        })
    }

    /// Borrows the validated `64`-byte contract allowlist.
    #[must_use]
    pub const fn principals(&self) -> &BTreeSet<PrincipalId> {
        &self.principals
    }

    /// Consumes `self`, returning the validated `64`-byte contract allowlist.
    #[must_use]
    pub fn into_principals(self) -> BTreeSet<PrincipalId> {
        self.principals
    }
}

impl VerifiedAliasNamespaceAllowlist {
    /// Validates `1..=MAX_SCOPE_ALLOWED_NAMESPACES` non-whitespace printable-ASCII alias namespaces (`1..=128` B, `LC-01`).
    pub fn try_new(
        params: VerifiedAliasNamespaceAllowlistConstructorParams,
    ) -> VerifiedAliasNamespaceAllowlistTryNewReturn {
        validate_alias_namespace_allowlist(&params.namespaces)?;
        Ok(Self {
            namespaces: params.namespaces,
        })
    }

    /// Borrows the validated alias-namespace allowlist.
    #[must_use]
    pub const fn namespaces(&self) -> &BTreeSet<String> {
        &self.namespaces
    }

    /// Consumes `self`, returning the validated alias-namespace allowlist.
    #[must_use]
    pub fn into_namespaces(self) -> BTreeSet<String> {
        self.namespaces
    }
}

impl ChainAccessScope {
    /// Validates `CAIP-2` namespace alignment, non-empty operations, archive permission, contract widths, and alias namespaces (`LC-01`, `LC04`).
    pub fn try_new(params: ChainAccessScopeConstructorParams) -> ChainAccessScopeTryNewReturn {
        let caip2_chain_id = match (
            params.chain_identifier,
            params.caip2_chain_id.into_narrowing(),
        ) {
            (ChainIdentifier::Base, Caip2ChainIdNarrowing::Eip155(id)) => id.into_caip2_chain_id(),
            (ChainIdentifier::ChainPq, Caip2ChainIdNarrowing::ChainPq(id)) => {
                id.into_caip2_chain_id()
            }
            (ChainIdentifier::Base, mismatched @ Caip2ChainIdNarrowing::ChainPq(_)) => {
                return Err(ChainDeclarationError::ScopeCaip2NamespaceMismatch {
                    chain: ChainIdentifier::Base,
                    actual_namespace: mismatched.namespace(),
                });
            }
            (ChainIdentifier::ChainPq, mismatched @ Caip2ChainIdNarrowing::Eip155(_)) => {
                return Err(ChainDeclarationError::ScopeCaip2NamespaceMismatch {
                    chain: ChainIdentifier::ChainPq,
                    actual_namespace: mismatched.namespace(),
                });
            }
        };
        if params.allowed_operations.is_empty() {
            return Err(ChainDeclarationError::EmptyAllowedOperations);
        }
        if !params.permits_archive_history_reads
            && params
                .allowed_operations
                .contains(&ChainOperation::RecoverArchiveEnvelope)
        {
            return Err(ChainDeclarationError::ArchiveRecoveryDisallowedByScope);
        }
        match &params.contract_scope {
            ChainContractTargetScope::RegistryBoundDefaultsOnly => {}
            ChainContractTargetScope::AllowlistedPrincipals(principals) => {
                validate_contract_allowlist(principals, params.chain_identifier.principal_form())?;
            }
        }
        match &params.namespace_scope {
            ChainNamespaceTargetScope::NoAliasNamespaceReads => {}
            ChainNamespaceTargetScope::AllowlistedNamespaces(namespaces) => {
                if !params
                    .allowed_operations
                    .contains(&ChainOperation::ReadAssetSupplyAndParameterSets)
                {
                    return Err(
                        ChainDeclarationError::NamespaceAllowlistRequiresAssetReadOperation,
                    );
                }
                validate_alias_namespace_allowlist(namespaces)?;
            }
        }
        Ok(Self {
            chain_identifier: params.chain_identifier,
            caip2_chain_id,
            allowed_operations: params.allowed_operations,
            contract_scope: params.contract_scope,
            namespace_scope: params.namespace_scope,
            permits_archive_history_reads: params.permits_archive_history_reads,
        })
    }

    /// Infallibly constructs [`ChainAccessScope`] from pre-validated typed state with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedChainAccessScopeParams) -> Self {
        let (chain_identifier, caip2_chain_id, contract_scope) = match params.contract_binding {
            ValidatedChainContractBinding::Base {
                caip2_chain_id,
                allowlisted_contracts,
            } => (
                ChainIdentifier::Base,
                caip2_chain_id.into_caip2_chain_id(),
                match allowlisted_contracts {
                    None => ChainContractTargetScope::RegistryBoundDefaultsOnly,
                    Some(allowlist) => {
                        ChainContractTargetScope::AllowlistedPrincipals(allowlist.into_principals())
                    }
                },
            ),
            ValidatedChainContractBinding::ChainPq {
                caip2_chain_id,
                allowlisted_contracts,
            } => (
                ChainIdentifier::ChainPq,
                caip2_chain_id.into_caip2_chain_id(),
                match allowlisted_contracts {
                    None => ChainContractTargetScope::RegistryBoundDefaultsOnly,
                    Some(allowlist) => {
                        ChainContractTargetScope::AllowlistedPrincipals(allowlist.into_principals())
                    }
                },
            ),
        };
        let (allowed_operations, namespace_scope, permits_archive_history_reads) =
            match params.operations_and_namespaces {
                ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
                    primary_operation,
                    additional_operations,
                } => {
                    let mut ops = BTreeSet::from([primary_operation.into_chain_operation()]);
                    for op in additional_operations {
                        ops.insert(op.into_chain_operation());
                    }
                    (ops, ChainNamespaceTargetScope::NoAliasNamespaceReads, false)
                }
                ValidatedOperationsAndNamespaces::NoNamespacesArchivePermitted {
                    primary_operation,
                    additional_operations,
                } => {
                    let mut ops = BTreeSet::from([primary_operation]);
                    ops.extend(additional_operations);
                    (ops, ChainNamespaceTargetScope::NoAliasNamespaceReads, true)
                }
                ValidatedOperationsAndNamespaces::AllowlistedNamespacesArchiveDisallowed {
                    allowlisted_namespaces,
                    additional_operations,
                } => {
                    let mut ops = BTreeSet::from([ChainOperation::ReadAssetSupplyAndParameterSets]);
                    for op in additional_operations {
                        ops.insert(op.into_chain_operation());
                    }
                    (
                        ops,
                        ChainNamespaceTargetScope::AllowlistedNamespaces(
                            allowlisted_namespaces.into_namespaces(),
                        ),
                        false,
                    )
                }
                ValidatedOperationsAndNamespaces::AllowlistedNamespacesArchivePermitted {
                    allowlisted_namespaces,
                    additional_operations,
                } => {
                    let mut ops = BTreeSet::from([ChainOperation::ReadAssetSupplyAndParameterSets]);
                    ops.extend(additional_operations);
                    (
                        ops,
                        ChainNamespaceTargetScope::AllowlistedNamespaces(
                            allowlisted_namespaces.into_namespaces(),
                        ),
                        true,
                    )
                }
            };
        Self {
            chain_identifier,
            caip2_chain_id,
            allowed_operations,
            contract_scope,
            namespace_scope,
            permits_archive_history_reads,
        }
    }

    /// Declared chain member (`Base` or `ChainPq`).
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }

    /// Validated `CAIP-2` chain identifier.
    #[must_use]
    pub const fn caip2_chain_id(&self) -> &Caip2ChainId {
        &self.caip2_chain_id
    }

    /// Permitted `IChainPort` read operations.
    #[must_use]
    pub const fn allowed_operations(&self) -> &BTreeSet<ChainOperation> {
        &self.allowed_operations
    }

    /// Contract target scope.
    #[must_use]
    pub const fn contract_scope(&self) -> &ChainContractTargetScope {
        &self.contract_scope
    }

    /// Alias-namespace target scope.
    #[must_use]
    pub const fn namespace_scope(&self) -> &ChainNamespaceTargetScope {
        &self.namespace_scope
    }

    /// Whether archive history recovery is permitted on this handle.
    #[must_use]
    pub const fn permits_archive_history_reads(&self) -> bool {
        self.permits_archive_history_reads
    }

    /// Consuming exhaustive chain narrowing checking nothing again.
    #[must_use]
    pub fn into_chain_narrowing(self) -> ChainAccessScopeChainNarrowing {
        match self.chain_identifier {
            ChainIdentifier::Base => {
                ChainAccessScopeChainNarrowing::Base(BaseChainAccessScope { inner: self })
            }
            ChainIdentifier::ChainPq => {
                ChainAccessScopeChainNarrowing::ChainPq(ChainPqChainAccessScope { inner: self })
            }
        }
    }

    /// Returns `true` when `operation` is permitted by `self.allowed_operations`.
    #[must_use]
    pub fn admits_operation(&self, operation: ChainOperation) -> bool {
        self.allowed_operations.contains(&operation)
    }

    /// Returns `true` when `contract` is permitted under `RegistryBoundDefaultsOnly` or `AllowlistedPrincipals`.
    #[must_use]
    pub fn admits_contract(
        &self,
        contract: &PrincipalId,
        registry_contract: &PrincipalId,
        adapter_registry_contract: &PrincipalId,
    ) -> bool {
        match &self.contract_scope {
            ChainContractTargetScope::RegistryBoundDefaultsOnly => {
                contract == registry_contract || contract == adapter_registry_contract
            }
            ChainContractTargetScope::AllowlistedPrincipals(principals) => {
                principals.contains(contract)
            }
        }
    }

    /// Returns `true` when `namespace` is permitted under `AllowlistedNamespaces` (`false` under `NoAliasNamespaceReads`).
    #[must_use]
    pub fn admits_namespace(&self, namespace: &str) -> bool {
        match &self.namespace_scope {
            ChainNamespaceTargetScope::NoAliasNamespaceReads => false,
            ChainNamespaceTargetScope::AllowlistedNamespaces(namespaces) => {
                namespaces.contains(namespace)
            }
        }
    }

    /// Returns `true` iff `requested` lies strictly within `self` across chain ID, operations, archive flag, contracts, and namespaces without widening authority.
    #[must_use]
    pub fn contains_subscope(&self, requested: &Self) -> bool {
        if self.chain_identifier != requested.chain_identifier
            || self.caip2_chain_id != requested.caip2_chain_id
            || !requested
                .allowed_operations
                .is_subset(&self.allowed_operations)
            || (requested.permits_archive_history_reads && !self.permits_archive_history_reads)
        {
            return false;
        }
        let contracts_contained = match (&self.contract_scope, &requested.contract_scope) {
            (
                ChainContractTargetScope::RegistryBoundDefaultsOnly,
                ChainContractTargetScope::RegistryBoundDefaultsOnly,
            ) => true,
            (
                ChainContractTargetScope::AllowlistedPrincipals(parent),
                ChainContractTargetScope::AllowlistedPrincipals(child),
            ) => child.is_subset(parent),
            (
                ChainContractTargetScope::RegistryBoundDefaultsOnly,
                ChainContractTargetScope::AllowlistedPrincipals(_),
            )
            | (
                ChainContractTargetScope::AllowlistedPrincipals(_),
                ChainContractTargetScope::RegistryBoundDefaultsOnly,
            ) => false,
        };
        if !contracts_contained {
            return false;
        }
        match (&self.namespace_scope, &requested.namespace_scope) {
            (
                ChainNamespaceTargetScope::NoAliasNamespaceReads
                | ChainNamespaceTargetScope::AllowlistedNamespaces(_),
                ChainNamespaceTargetScope::NoAliasNamespaceReads,
            ) => true,
            (
                ChainNamespaceTargetScope::NoAliasNamespaceReads,
                ChainNamespaceTargetScope::AllowlistedNamespaces(_),
            ) => false,
            (
                ChainNamespaceTargetScope::AllowlistedNamespaces(parent),
                ChainNamespaceTargetScope::AllowlistedNamespaces(child),
            ) => child.is_subset(parent),
        }
    }
}

impl BaseChainAccessScope {
    /// Borrows the underlying validated [`ChainAccessScope`].
    #[must_use]
    pub const fn as_access_scope(&self) -> &ChainAccessScope {
        &self.inner
    }

    /// Widens losslessly back to [`ChainAccessScope`].
    #[must_use]
    pub fn into_access_scope(self) -> ChainAccessScope {
        self.inner
    }
}

impl ChainPqChainAccessScope {
    /// Borrows the underlying validated [`ChainAccessScope`].
    #[must_use]
    pub const fn as_access_scope(&self) -> &ChainAccessScope {
        &self.inner
    }

    /// Widens losslessly back to [`ChainAccessScope`].
    #[must_use]
    pub fn into_access_scope(self) -> ChainAccessScope {
        self.inner
    }
}

impl ChainAccessScopeChainNarrowing {
    /// Borrows the underlying validated [`ChainAccessScope`].
    #[must_use]
    pub const fn as_access_scope(&self) -> &ChainAccessScope {
        match self {
            Self::Base(base) => base.as_access_scope(),
            Self::ChainPq(pq) => pq.as_access_scope(),
        }
    }

    /// Widens losslessly back to [`ChainAccessScope`].
    #[must_use]
    pub fn into_access_scope(self) -> ChainAccessScope {
        match self {
            Self::Base(base) => base.into_access_scope(),
            Self::ChainPq(pq) => pq.into_access_scope(),
        }
    }
}
