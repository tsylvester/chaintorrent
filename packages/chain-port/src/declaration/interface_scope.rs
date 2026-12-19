//! Holder-scoped least-authority [`ChainAccessScope`], target contract and alias-namespace scopes, invariant-checked allowlist witnesses, validated parameters, and chain-narrowing wrappers for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ChainPqCaip2ChainId, Eip155Caip2ChainId,
};

use crate::ledger_views::ChainIdentifier;

use super::interface::{ChainOperation, NonArchiveChainOperation};
use super::interface_error::ChainDeclarationError;

/// Closed contract-target authority scope for a holder-scoped [`ChainAccessScope`] (`LC-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainContractTargetScope {
    /// Restricts reads strictly to the chain service's `{registry_contract, adapter_registry_contract}` pair.
    RegistryBoundDefaultsOnly,
    /// Restricts reads strictly to the explicit non-empty bounded contract [`PrincipalId`] allowlist.
    AllowlistedPrincipals(BTreeSet<PrincipalId>),
}

/// Closed alias-namespace target authority scope for a holder-scoped [`ChainAccessScope`] (`LC-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainNamespaceTargetScope {
    /// Forbids all `AliasRecord` namespace queries on this handle.
    NoAliasNamespaceReads,
    /// Restricts `AliasRecord` queries strictly to the explicit non-empty bounded printable-ASCII namespace allowlist.
    AllowlistedNamespaces(BTreeSet<String>),
}

/// Constructor parameters for [`VerifiedBaseContractAllowlist::try_new`] (`LC-01`, `LC04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseContractAllowlistConstructorParams {
    /// Candidate `1..=MAX_SCOPE_ALLOWED_CONTRACTS` `20`-byte `EvmBytes20` contract principals.
    pub principals: BTreeSet<PrincipalId>,
}

/// Two-arm boundary constructor return type for [`VerifiedBaseContractAllowlist::try_new`].
pub type VerifiedBaseContractAllowlistTryNewReturn =
    Result<VerifiedBaseContractAllowlist, ChainDeclarationError>;

/// Invariant-checked non-empty bounded allowlist of `20`-byte `Base` `EvmBytes20` contract principals (`LC-01`, `LC04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseContractAllowlist {
    pub(super) principals: BTreeSet<PrincipalId>,
}

/// Constructor parameters for [`VerifiedChainPqContractAllowlist::try_new`] (`LC-01`, `LC04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqContractAllowlistConstructorParams {
    /// Candidate `1..=MAX_SCOPE_ALLOWED_CONTRACTS` `64`-byte `ProtocolBytes64` contract principals.
    pub principals: BTreeSet<PrincipalId>,
}

/// Two-arm boundary constructor return type for [`VerifiedChainPqContractAllowlist::try_new`].
pub type VerifiedChainPqContractAllowlistTryNewReturn =
    Result<VerifiedChainPqContractAllowlist, ChainDeclarationError>;

/// Invariant-checked non-empty bounded allowlist of `64`-byte `Chain_PQ` `ProtocolBytes64` contract principals (`LC-01`, `LC04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqContractAllowlist {
    pub(super) principals: BTreeSet<PrincipalId>,
}

/// Constructor parameters for [`VerifiedAliasNamespaceAllowlist::try_new`] (`LC-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedAliasNamespaceAllowlistConstructorParams {
    /// Candidate `1..=MAX_SCOPE_ALLOWED_NAMESPACES` non-whitespace printable-ASCII alias namespaces (`1..=128` bytes each).
    pub namespaces: BTreeSet<String>,
}

/// Two-arm boundary constructor return type for [`VerifiedAliasNamespaceAllowlist::try_new`].
pub type VerifiedAliasNamespaceAllowlistTryNewReturn =
    Result<VerifiedAliasNamespaceAllowlist, ChainDeclarationError>;

/// Invariant-checked non-empty bounded allowlist of printable-ASCII `AliasRecord` namespaces (`LC-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedAliasNamespaceAllowlist {
    pub(super) namespaces: BTreeSet<String>,
}

/// Boundary constructor parameters for [`ChainAccessScope::try_new`] (`LC-01`, `LC04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAccessScopeConstructorParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// `CAIP-2` chain identifier (`eip155:<id>` on `Base`, `chainpq:<id>` on `ChainPq`).
    pub caip2_chain_id: Caip2ChainId,
    /// Non-empty set of `IChainPort` operations permitted on this holder handle.
    pub allowed_operations: BTreeSet<ChainOperation>,
    /// Contract target authority (`RegistryBoundDefaultsOnly` or width-matched `AllowlistedPrincipals`).
    pub contract_scope: ChainContractTargetScope,
    /// Alias-namespace target authority (`NoAliasNamespaceReads` or `AllowlistedNamespaces`).
    pub namespace_scope: ChainNamespaceTargetScope,
    /// Whether archive history recovery (`RecoverArchiveEnvelope`) is permitted.
    pub permits_archive_history_reads: bool,
}

/// Two-arm boundary constructor return type for [`ChainAccessScope::try_new`].
pub type ChainAccessScopeTryNewReturn = Result<ChainAccessScope, ChainDeclarationError>;

/// Chain-matched `CAIP-2` and contract-allowlist binding for infallible [`ChainAccessScope::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedChainContractBinding {
    /// Stage-1 `Base` `eip155:<chain_id>` and optional `20`-byte contract allowlist.
    Base {
        /// Validated `eip155:<chain_id>` `CAIP-2` chain identifier.
        caip2_chain_id: Eip155Caip2ChainId,
        /// Optional `1..=32` `20`-byte contract allowlist (`None` selects `RegistryBoundDefaultsOnly`).
        allowlisted_contracts: Option<VerifiedBaseContractAllowlist>,
    },
    /// Stage-2 `Chain_PQ` `chainpq:<chain_id>` and optional `64`-byte contract allowlist.
    ChainPq {
        /// Validated `chainpq:<chain_id>` `CAIP-2` chain identifier.
        caip2_chain_id: ChainPqCaip2ChainId,
        /// Optional `1..=32` `64`-byte contract allowlist (`None` selects `RegistryBoundDefaultsOnly`).
        allowlisted_contracts: Option<VerifiedChainPqContractAllowlist>,
    },
}

/// Operation, archive-history, and alias-namespace authority sum making empty operations, unpermitted archive recovery, and unexercised namespace allowlists unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedOperationsAndNamespaces {
    /// No alias-namespace reads and archive history disallowed (`RecoverArchiveEnvelope` unrepresentable).
    NoNamespacesArchiveDisallowed {
        /// Primary non-archive operation guaranteeing non-empty `allowed_operations`.
        primary_operation: NonArchiveChainOperation,
        /// Additional non-archive operations.
        additional_operations: BTreeSet<NonArchiveChainOperation>,
    },
    /// No alias-namespace reads with archive history permitted.
    NoNamespacesArchivePermitted {
        /// Primary operation guaranteeing non-empty `allowed_operations`.
        primary_operation: ChainOperation,
        /// Additional operations (including optional `RecoverArchiveEnvelope`).
        additional_operations: BTreeSet<ChainOperation>,
    },
    /// Allowlisted alias namespaces (`ReadAssetSupplyAndParameterSets` automatically included) with archive history disallowed.
    AllowlistedNamespacesArchiveDisallowed {
        /// Validated non-empty printable-ASCII alias-namespace allowlist.
        allowlisted_namespaces: VerifiedAliasNamespaceAllowlist,
        /// Additional non-archive operations alongside `ReadAssetSupplyAndParameterSets`.
        additional_operations: BTreeSet<NonArchiveChainOperation>,
    },
    /// Allowlisted alias namespaces (`ReadAssetSupplyAndParameterSets` automatically included) with archive history permitted.
    AllowlistedNamespacesArchivePermitted {
        /// Validated non-empty printable-ASCII alias-namespace allowlist.
        allowlisted_namespaces: VerifiedAliasNamespaceAllowlist,
        /// Additional operations alongside `ReadAssetSupplyAndParameterSets`.
        additional_operations: BTreeSet<ChainOperation>,
    },
}

/// Pre-validated parameters consumed by infallible [`ChainAccessScope::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainAccessScopeParams {
    /// Chain-matched `CAIP-2` identity and contract target scope.
    pub contract_binding: ValidatedChainContractBinding,
    /// Non-empty operation, archive-history, and alias-namespace authority bundle.
    pub operations_and_namespaces: ValidatedOperationsAndNamespaces,
}

/// Holder-scoped least-authority chain access scope restricting an adapter handle to its declared chain, contracts, alias namespaces, and read operations (`LC-01`, `LC04`).
///
/// # Examples
///
/// ```
/// // Covers: LC-01, LC04, BRANCH-SCOPE-TRY-NEW-INFALLIBLE-AND-NARROWING-VALID, BRANCH-SCOPE-CONTAINMENT-CHECKS
/// // Contract: ChainAccessScope::from_validated constructs a least-authority handle without runtime checks, narrows by chain, and refuses widened subscopes.
/// // Arrange: Base ValidatedChainAccessScopeParams permitting EvaluateAuthorization, plus a wider scope also permitting EstimateFeeAndResources.
/// // Act: construct parent and child scopes via from_validated, narrow parent via into_chain_narrowing, and evaluate contains_subscope in both directions.
/// // Assert: narrowed arm is Base, parent contains narrower child, and narrower child refuses wider parent.
/// use std::collections::BTreeSet;
/// use chain_port::declaration::{
///     ChainAccessScope, ChainAccessScopeChainNarrowing, ChainOperation, NonArchiveChainOperation,
///     ValidatedChainAccessScopeParams, ValidatedChainContractBinding,
///     ValidatedOperationsAndNamespaces,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentAndVoucherFormsError,
/// };
///
/// // Arrange
/// let caip2 = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })?;
/// let narrower = ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
///     contract_binding: ValidatedChainContractBinding::Base {
///         caip2_chain_id: caip2.clone(),
///         allowlisted_contracts: None,
///     },
///     operations_and_namespaces: ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
///         primary_operation: NonArchiveChainOperation::EvaluateAuthorization,
///         additional_operations: BTreeSet::new(),
///     },
/// });
/// let wider = ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
///     contract_binding: ValidatedChainContractBinding::Base {
///         caip2_chain_id: caip2,
///         allowlisted_contracts: None,
///     },
///     operations_and_namespaces: ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
///         primary_operation: NonArchiveChainOperation::EvaluateAuthorization,
///         additional_operations: BTreeSet::from([NonArchiveChainOperation::EstimateFeeAndResources]),
///     },
/// });
///
/// // Act
/// let wider_contains_narrower = wider.contains_subscope(&narrower);
/// let narrower_contains_wider = narrower.contains_subscope(&wider);
/// let narrowed = narrower.clone().into_chain_narrowing();
///
/// // Assert
/// assert!(wider_contains_narrower);
/// assert!(!narrower_contains_wider);
/// assert!(wider.admits_operation(ChainOperation::EstimateFeeAndResources));
/// assert!(!narrower.admits_operation(ChainOperation::EstimateFeeAndResources));
/// match narrowed {
///     ChainAccessScopeChainNarrowing::Base(base) => assert_eq!(base.into_access_scope(), narrower),
///     ChainAccessScopeChainNarrowing::ChainPq(_) => panic!("expected Base narrowing"),
/// }
/// # Ok::<(), IntentAndVoucherFormsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAccessScope {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) caip2_chain_id: Caip2ChainId,
    pub(super) allowed_operations: BTreeSet<ChainOperation>,
    pub(super) contract_scope: ChainContractTargetScope,
    pub(super) namespace_scope: ChainNamespaceTargetScope,
    pub(super) permits_archive_history_reads: bool,
}

/// Validated [`ChainAccessScope`] narrowed to Stage-1 `Base` (`ChainIdentifier::Base`, `Eip155`, `20`-byte contracts).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseChainAccessScope {
    pub(super) inner: ChainAccessScope,
}

/// Validated [`ChainAccessScope`] narrowed to Stage-2 `Chain_PQ` (`ChainIdentifier::ChainPq`, `ChainPq`, `64`-byte contracts).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqChainAccessScope {
    pub(super) inner: ChainAccessScope,
}

/// Closed consuming chain-narrowing sum returned by [`ChainAccessScope::into_chain_narrowing`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainAccessScopeChainNarrowing {
    /// Narrowed Stage-1 `Base` access scope.
    Base(BaseChainAccessScope),
    /// Narrowed Stage-2 `Chain_PQ` access scope.
    ChainPq(ChainPqChainAccessScope),
}
