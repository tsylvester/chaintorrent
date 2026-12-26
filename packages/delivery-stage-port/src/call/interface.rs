//! Production family-call collaborator map, call parameters, direct return/future/function-pointer aliases, and `test-support` contract interface re-exports for [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};

use crate::declaration::DeliveryStageIdentifier;
use crate::port::{
    DeliveryStagePortFuture, DeliveryStagePortParams, DeliveryStagePortPayload,
    DeliveryStagePortReturn, IDeliveryStagePort,
};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    DeliveryStageConsumerContractFn, DeliveryStageConsumerContractFuture,
    DeliveryStageConsumerContractParams, DeliveryStageConsumerContractPayload,
    DeliveryStageConsumerContractReturn, DeliveryStageConsumerContractSuccessReturn,
    DeliveryStageConsumerRefusedFormCase, DeliveryStageConsumerValueRefusalCase,
    DeliveryStageContractDeps, DeliveryStageContractError, DeliveryStageContractSection,
    DeliveryStageOutputDefect, DeliveryStageProducerCase, DeliveryStageProducerContractFn,
    DeliveryStageProducerContractFuture, DeliveryStageProducerContractParams,
    DeliveryStageProducerContractPayload, DeliveryStageProducerContractReturn,
    DeliveryStageProducerContractSuccessReturn,
};

/// Collaborator map keyed by totally ordered [`DeliveryStageIdentifier`] holding dynamically dispatchable [`IDeliveryStagePort`] trait objects (`CD-01` to `CD-06`, `CD-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01@v3, BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY
/// // Contract: DeliveryStageCallDeps is Send + Sync and formats solely the sorted DeliveryStageIdentifier::name keys present in members without exposing port internals or secret material.
/// // Arrange: an empty DeliveryStageCallDeps collaborator map.
/// // Act: format DeliveryStageCallDeps via std::fmt::Debug and verify Send + Sync bounds.
/// // Assert: Debug output names DeliveryStageCallDeps and members with an empty key list and DeliveryStageCallDeps is Send + Sync.
/// use std::collections::BTreeMap;
///
/// use delivery_stage_port::call::DeliveryStageCallDeps;
///
/// fn assert_send_sync<T: Send + Sync>() {}
///
/// // Arrange
/// let deps = DeliveryStageCallDeps {
///     members: BTreeMap::new(),
/// };
///
/// // Act
/// let rendered = format!("{deps:?}");
///
/// // Assert
/// assert_send_sync::<DeliveryStageCallDeps>();
/// assert!(rendered.contains("DeliveryStageCallDeps"));
/// assert!(rendered.contains("members: []"));
/// ```
pub struct DeliveryStageCallDeps {
    /// Ordered map of registered delivery-stage port members keyed by closed [`DeliveryStageIdentifier`].
    pub members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>,
}

impl Debug for DeliveryStageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_names: Vec<&'static str> = self.members.keys().map(|id| id.name()).collect();
        f.debug_struct("DeliveryStageCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

/// Fixed-plan call parameters selecting a declared delivery-stage member and binding validated [`DeliveryStagePortParams`] (`CD-01` to `CD-06`, `CD-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01@v3, CD-03@v3
/// // Contract: DeliveryStageCallParams binds DeliveryStageIdentifier alongside DeliveryStagePortParams with Copy and total Ord ordering.
/// // Arrange: a validated ChainPq MintDeliveryForm and Terminal finality declaration inside DeliveryStagePortParams.
/// // Act: construct DeliveryStageCallParams, copy it by value, and check equality.
/// // Assert: identifier equals SettlementDelivery and the copied params equal the original.
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use delivery_stage_port::call::DeliveryStageCallParams;
/// use delivery_stage_port::declaration::{
///     DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclaration,
///     DeliveryStageFinalityDeclarationConstructorParams, DeliveryStageFinalityMode,
///     DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageRefusalCapability,
///     MintDeliveryForm, MintDeliveryFormConstructorParams,
/// };
/// use delivery_stage_port::port::DeliveryStagePortParams;
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
///
/// // Arrange
/// let mint_form = MintDeliveryForm::try_new(MintDeliveryFormConstructorParams {
///     statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
///     minimum_settlement_tier: SettlementTierIdentifier::Hard,
///     is_priced: true,
/// })?;
/// let finality = DeliveryStageFinalityDeclaration::try_new(
///     DeliveryStageFinalityDeclarationConstructorParams {
///         finality_mode: DeliveryStageFinalityMode::Terminal,
///         crash_repetition: DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
///         refusal_capability: DeliveryStageRefusalCapability::PreEffectOnly,
///         declares_idempotent_finalizer: false,
///         declares_idempotent_compensation: false,
///         execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// )?;
/// let params = DeliveryStageCallParams {
///     identifier: DeliveryStageIdentifier::SettlementDelivery,
///     port_params: DeliveryStagePortParams {
///         selected_form: DeliveryStageFormDescriptor::Mint(mint_form),
///         release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         expected_verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
///         finality,
///         enforces_delivery_only_ownership_guard: true,
///     },
/// };
///
/// // Act
/// let copied = params;
///
/// // Assert
/// assert_eq!(copied.identifier, DeliveryStageIdentifier::SettlementDelivery);
/// assert_eq!(copied, params);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageCallParams {
    /// Selected closed [`DeliveryStageIdentifier`] resolved in [`DeliveryStageCallDeps::members`].
    pub identifier: DeliveryStageIdentifier,
    /// Validated fixed-plan [`DeliveryStagePortParams`] forwarded to [`IDeliveryStagePort::invoke`].
    pub port_params: DeliveryStagePortParams,
}

/// Direct two-arm return alias for [`super::call_delivery_stage`] carrying zero per-function return wrapper (`CD-01` to `CD-06`, `CD-08`).
pub type DeliveryStageCallReturn = DeliveryStagePortReturn;

/// Heap-allocated sendable future returned by [`super::call_delivery_stage`].
pub type DeliveryStageCallFuture<'a> = DeliveryStagePortFuture<'a>;

/// Named function-pointer signature alias for [`super::call_delivery_stage`].
pub type DeliveryStageCallFn = for<'a> fn(
    &'a DeliveryStageCallDeps,
    DeliveryStageCallParams,
    DeliveryStagePortPayload,
) -> DeliveryStageCallFuture<'a>;
