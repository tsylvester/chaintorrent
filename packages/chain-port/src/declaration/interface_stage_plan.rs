//! Stage settlement-tier policy, operation-admitting scope witnesses ([`VerifiedBaseOperationScope`] and [`VerifiedChainPqOperationScope`]), and [`ChainStagePlanParams`] types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{ChainPqCaip2ChainId, Eip155Caip2ChainId};

use crate::ledger_views::ChainIdentifier;

use super::interface::{
    BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, ChainOperation,
    ChainPqAdmittedVerifierForm, ChainPqPricedHashCardForm, ChainPqRecipientArchiveEnvelopeForm,
    NonArchiveChainOperation, PricedSettlementTier,
};
use super::interface_error::ChainDeclarationError;
use super::interface_scope::{
    BaseChainAccessScope, ChainAccessScope, ChainPqChainAccessScope,
    ValidatedOperationsAndNamespaces, VerifiedAliasNamespaceAllowlist,
    VerifiedBaseContractAllowlist, VerifiedChainPqContractAllowlist,
};

/// Closed stage settlement-tier policy making `SettlementTierIdentifier::Included` unrepresentable on priced plans (`LC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedStageSettlementTierPolicy {
    /// Zero-price deployment admitting any settlement tier from `Included` upward.
    Unpriced {
        /// Declared minimum settlement finality tier.
        minimum_tier: SettlementTierIdentifier,
    },
    /// Priced deployment restricted strictly to `Soft`, `Hard`, or `Settled`.
    PricedSoftOrHigher(PricedSettlementTier),
}

/// Operation-including authority bundle guaranteeing `target_operation` is present in `allowed_operations` while preserving archive-history and alias-namespace invariants.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedOperationIncludedScope {
    /// No alias-namespace reads and archive history disallowed (`target_operation` restricted to [`NonArchiveChainOperation`]).
    NoNamespacesArchiveDisallowed {
        /// Stage target non-archive operation automatically inserted into `allowed_operations`.
        target_operation: NonArchiveChainOperation,
        /// Additional permitted non-archive operations.
        additional_operations: BTreeSet<NonArchiveChainOperation>,
    },
    /// No alias-namespace reads with archive history permitted.
    NoNamespacesArchivePermitted {
        /// Stage target operation automatically inserted into `allowed_operations`.
        target_operation: ChainOperation,
        /// Additional permitted operations.
        additional_operations: BTreeSet<ChainOperation>,
    },
    /// Allowlisted alias namespaces (`ReadAssetSupplyAndParameterSets` and `target_operation` included) with archive history disallowed.
    AllowlistedNamespacesArchiveDisallowed {
        /// Stage target non-archive operation automatically inserted into `allowed_operations`.
        target_operation: NonArchiveChainOperation,
        /// Validated non-empty printable-ASCII alias-namespace allowlist.
        allowlisted_namespaces: VerifiedAliasNamespaceAllowlist,
        /// Additional permitted non-archive operations.
        additional_operations: BTreeSet<NonArchiveChainOperation>,
    },
    /// Allowlisted alias namespaces (`ReadAssetSupplyAndParameterSets` and `target_operation` included) with archive history permitted.
    AllowlistedNamespacesArchivePermitted {
        /// Stage target operation automatically inserted into `allowed_operations`.
        target_operation: ChainOperation,
        /// Validated non-empty printable-ASCII alias-namespace allowlist.
        allowlisted_namespaces: VerifiedAliasNamespaceAllowlist,
        /// Additional permitted operations.
        additional_operations: BTreeSet<ChainOperation>,
    },
}

/// Constructor parameters for [`VerifiedBaseOperationScope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseOperationScopeConstructorParams {
    /// Target `IChainPort` operation required by the stage plan.
    pub operation: ChainOperation,
    /// Narrowed `Base` access scope that must admit `operation`.
    pub required_access_scope: BaseChainAccessScope,
}

/// Validated parameters consumed by infallible [`VerifiedBaseOperationScope::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedBaseOperationScopeParams {
    /// Narrowed `eip155:<chain_id>` `CAIP-2` chain identifier.
    pub caip2_chain_id: Eip155Caip2ChainId,
    /// Optional explicit `20`-byte contract allowlist (`None` selects `RegistryBoundDefaultsOnly`).
    pub allowlisted_contracts: Option<VerifiedBaseContractAllowlist>,
    /// Operation-including scope authority bundle.
    pub operation_and_scope: ValidatedOperationIncludedScope,
}

/// Two-arm boundary constructor return type for [`VerifiedBaseOperationScope::try_new`].
pub type VerifiedBaseOperationScopeTryNewReturn =
    Result<VerifiedBaseOperationScope, ChainDeclarationError>;

/// Relational witness proving a narrowed [`BaseChainAccessScope`] admits `operation`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseOperationScope {
    pub(super) operation: ChainOperation,
    pub(super) required_access_scope: BaseChainAccessScope,
}

/// Constructor parameters for [`VerifiedChainPqOperationScope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqOperationScopeConstructorParams {
    /// Target `IChainPort` operation required by the stage plan.
    pub operation: ChainOperation,
    /// Narrowed `Chain_PQ` access scope that must admit `operation`.
    pub required_access_scope: ChainPqChainAccessScope,
}

/// Validated parameters consumed by infallible [`VerifiedChainPqOperationScope::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainPqOperationScopeParams {
    /// Narrowed `chainpq:<chain_id>` `CAIP-2` chain identifier.
    pub caip2_chain_id: ChainPqCaip2ChainId,
    /// Optional explicit `64`-byte contract allowlist (`None` selects `RegistryBoundDefaultsOnly`).
    pub allowlisted_contracts: Option<VerifiedChainPqContractAllowlist>,
    /// Operation-including scope authority bundle.
    pub operation_and_scope: ValidatedOperationIncludedScope,
}

/// Two-arm boundary constructor return type for [`VerifiedChainPqOperationScope::try_new`].
pub type VerifiedChainPqOperationScopeTryNewReturn =
    Result<VerifiedChainPqOperationScope, ChainDeclarationError>;

/// Relational witness proving a narrowed [`ChainPqChainAccessScope`] admits `operation`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqOperationScope {
    pub(super) operation: ChainOperation,
    pub(super) required_access_scope: ChainPqChainAccessScope,
}

/// Closed `Base` stage pricing, finality-tier, and hash-card policy (`LC-03`, `LC-04`, `S23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedBaseStagePricingAndHashCard {
    /// Zero-price public `Base` stage plan admitting `FirstFinderEscrowPublic`, `PublicRightsHolder`, or `ProjectPackageDogfood`.
    Unpriced {
        /// Minimum settlement finality tier.
        minimum_tier: SettlementTierIdentifier,
        /// Optional unpriced `Base` hash-card form filter.
        expected_hash_card_form: Option<BaseUnpricedHashCardForm>,
    },
    /// Priced project-package dogfood `Base` stage plan restricted to `Soft` or higher finality and excluding `FirstFinderEscrowPublic`, `PublicRightsHolder`, and `Confidential`.
    PricedProjectDogfood {
        /// Narrowed `Soft`, `Hard`, or `Settled` minimum finality tier.
        minimum_tier: PricedSettlementTier,
        /// Whether `expected_hash_card_form` is pinned to `ExplicitPublisherPublicProjectPackage` (`true`) or left unfiltered (`false`).
        constrain_to_project_package_hash_card: bool,
    },
}

/// Closed `Chain_PQ` stage pricing, finality-tier, and hash-card policy (`LC-03`, `LC-04`, `S43`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedChainPqStagePricingAndHashCard {
    /// Zero-price `Chain_PQ` catalog stage plan admitting any hash-card form across all settlement tiers.
    UnpricedCatalog {
        /// Minimum settlement finality tier.
        minimum_tier: SettlementTierIdentifier,
        /// Optional hash-card form filter.
        expected_hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    },
    /// Priced `Chain_PQ` catalog stage plan requiring `Soft` or higher finality and excluding `$0.00`-only `FirstFinderEscrowPublic`.
    PricedSoftOrHigher {
        /// Narrowed `Soft`, `Hard`, or `Settled` minimum finality tier.
        minimum_tier: PricedSettlementTier,
        /// Optional priced `Chain_PQ` hash-card form filter.
        expected_hash_card_form: Option<ChainPqPricedHashCardForm>,
    },
}

/// Chain-matched stage plan binding consumed by infallible [`ChainStagePlanParams::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedChainStagePlanBinding {
    /// Stage-1 `Base` stage plan binding (`DualStage` release set, `Evm` chain forms, `$0.00`/dogfood policy).
    Base {
        /// Validated `Base` operation and access-scope witness.
        operation_scope: VerifiedBaseOperationScope,
        /// Validated `Base` pricing, settlement-tier, and hash-card policy.
        pricing_and_hash_card: ValidatedBaseStagePricingAndHashCard,
        /// Optional expected delivery-proof verifier form.
        expected_verifier_form: Option<VerifierForm>,
        /// Optional expected recipient-delivery archive `E_n` envelope form.
        expected_archive_envelope_form: Option<BaseRecipientArchiveEnvelopeForm>,
    },
    /// Stage-2 `Chain_PQ` stage plan binding (`Pq` chain forms, post-quantum/conjunctive verifiers and archive envelopes).
    ChainPq {
        /// Validated `Chain_PQ` operation and access-scope witness.
        operation_scope: VerifiedChainPqOperationScope,
        /// Release compatibility-set form (`DualStage` or `PostQuantumOnly`).
        release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
        /// Validated `Chain_PQ` pricing, settlement-tier, and hash-card policy.
        pricing_and_hash_card: ValidatedChainPqStagePricingAndHashCard,
        /// Optional expected post-quantum/conjunctive verifier form.
        expected_verifier_form: Option<ChainPqAdmittedVerifierForm>,
        /// Optional expected post-quantum/conjunctive recipient-delivery archive `E_n` envelope form.
        expected_archive_envelope_form: Option<ChainPqRecipientArchiveEnvelopeForm>,
    },
}

/// Validated parameters consumed by infallible [`ChainStagePlanParams::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainStagePlanParams {
    /// Chain-matched operation, scope, release-set, pricing-tier, verifier, and archive-envelope binding.
    pub chain_binding: ValidatedChainStagePlanBinding,
    /// Optional expected `LI-01` content-terms form filter.
    pub expected_content_terms_form: Option<ContentTermsFormDescriptor>,
    /// Optional expected `CAIP-19` / `bytes64` payment-asset form filter.
    pub expected_payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    /// Optional read-observation idempotency correlation scope.
    pub observation_correlation_scope: Option<ExecutionIdempotencyScopeKind>,
}

/// Boundary constructor parameters for [`ChainStagePlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainStagePlanParamsConstructorParams {
    /// Selected read-only `IChainPort` operation.
    pub operation: ChainOperation,
    /// Expected chain member (`Base` or `ChainPq`).
    pub expected_chain: ChainIdentifier,
    /// Expected `chain-forms-port` member (`Evm` on `Base`, `Pq` on `ChainPq`).
    pub expected_chain_forms: ChainFormsIdentifier,
    /// Required least-authority access scope matching `expected_chain` and admitting `operation`.
    pub required_access_scope: ChainAccessScope,
    /// Release compatibility-set form (`PostQuantumOnly` refused on `Base`).
    pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    /// Required minimum settlement finality tier (`Soft` or higher when `is_priced_deployment`).
    pub minimum_settlement_tier: SettlementTierIdentifier,
    /// Whether the stage plan targets a priced deployment (`LC-04`).
    pub is_priced_deployment: bool,
    /// Optional read-observation idempotency correlation scope.
    pub observation_correlation_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional expected deployment hash-card form filter (`LC-03`, `S23`).
    pub expected_hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional expected `LI-01` content-terms form filter.
    pub expected_content_terms_form: Option<ContentTermsFormDescriptor>,
    /// Optional expected delivery-proof verifier form filter (`BS29`).
    pub expected_verifier_form: Option<VerifierForm>,
    /// Optional expected payment-asset form filter (`LC-10`).
    pub expected_payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    /// Optional expected recipient-delivery archive `E_n` envelope form filter (`LC-05`, `BS29`).
    pub expected_archive_envelope_form: Option<EnvelopeProductFormDescriptor>,
}

/// Two-arm boundary constructor return type for [`ChainStagePlanParams::try_new`].
pub type ChainStagePlanParamsTryNewReturn = Result<ChainStagePlanParams, ChainDeclarationError>;

/// Validated `chain-port` stage plan parameters checked ahead of DAG fold and receipt acceptance.
///
/// # Examples
///
/// ```
/// // Covers: LC-04, BS29, BRANCH-STAGE-PLAN-PARAMS-VALID-INFALLIBLE-AND-SLOT-FORMS
/// // Contract: ChainStagePlanParams::from_validated constructs a priced Chain_PQ stage plan with Soft-or-higher settlement finality and post-quantum verifier binding without runtime re-checks.
/// // Arrange: ValidatedChainStagePlanParams for Chain_PQ VerifyStateAndEventProofs at PricedSettlementTier::Hard and Lnp22VeCat5RegimeB.
/// // Act: construct ChainStagePlanParams via from_validated and inspect projected fields.
/// // Assert: expected_chain is ChainPq, minimum_settlement_tier is Hard, is_priced_deployment is true, and expected_verifier_form is Some(Lnp22VeCat5RegimeB).
/// use std::collections::BTreeSet;
/// use chain_port::declaration::{
///     ChainPqAdmittedVerifierForm, ChainPqPricedHashCardForm, ChainStagePlanParams,
///     NonArchiveChainOperation, PricedSettlementTier, ValidatedChainPqOperationScopeParams,
///     ValidatedChainPqStagePricingAndHashCard, ValidatedChainStagePlanBinding,
///     ValidatedChainStagePlanParams, ValidatedOperationIncludedScope,
///     VerifiedChainPqOperationScope,
/// };
/// use chain_port::ledger_views::ChainIdentifier;
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::delivery_statements::VerifierForm;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::{
///     ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams, IntentAndVoucherFormsError,
/// };
///
/// // Arrange
/// let caip2 = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams {
///     chain_id: 512_001,
/// })?;
/// let op_scope = VerifiedChainPqOperationScope::from_validated(
///     ValidatedChainPqOperationScopeParams {
///         caip2_chain_id: caip2,
///         allowlisted_contracts: None,
///         operation_and_scope: ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
///             target_operation: NonArchiveChainOperation::VerifyStateAndEventProofs,
///             additional_operations: BTreeSet::new(),
///         },
///     },
/// );
///
/// // Act
/// let plan = ChainStagePlanParams::from_validated(ValidatedChainStagePlanParams {
///     chain_binding: ValidatedChainStagePlanBinding::ChainPq {
///         operation_scope: op_scope,
///         release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         pricing_and_hash_card: ValidatedChainPqStagePricingAndHashCard::PricedSoftOrHigher {
///             minimum_tier: PricedSettlementTier::Hard,
///             expected_hash_card_form: Some(ChainPqPricedHashCardForm::ConfidentialCatalog),
///         },
///         expected_verifier_form: Some(ChainPqAdmittedVerifierForm::Lnp22VeCat5RegimeB),
///         expected_archive_envelope_form: None,
///     },
///     expected_content_terms_form: None,
///     expected_payment_asset_form: None,
///     observation_correlation_scope: None,
/// });
///
/// // Assert
/// assert_eq!(plan.expected_chain(), ChainIdentifier::ChainPq);
/// assert_eq!(plan.minimum_settlement_tier(), SettlementTierIdentifier::Hard);
/// assert!(plan.is_priced_deployment());
/// assert_eq!(plan.expected_verifier_form(), Some(VerifierForm::Lnp22VeCat5RegimeB));
/// # Ok::<(), IntentAndVoucherFormsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainStagePlanParams {
    pub(super) operation: ChainOperation,
    pub(super) expected_chain: ChainIdentifier,
    pub(super) expected_chain_forms: ChainFormsIdentifier,
    pub(super) required_access_scope: ChainAccessScope,
    pub(super) release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    pub(super) minimum_settlement_tier: SettlementTierIdentifier,
    pub(super) is_priced_deployment: bool,
    pub(super) observation_correlation_scope: Option<ExecutionIdempotencyScopeKind>,
    pub(super) expected_hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    pub(super) expected_content_terms_form: Option<ContentTermsFormDescriptor>,
    pub(super) expected_verifier_form: Option<VerifierForm>,
    pub(super) expected_payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    pub(super) expected_archive_envelope_form: Option<EnvelopeProductFormDescriptor>,
}

pub(super) struct SplitOperationIncludedScope {
    pub(super) operation: ChainOperation,
    pub(super) operations_and_namespaces: ValidatedOperationsAndNamespaces,
}
