//! Operation-aligned output structs, unified stage output union, and settlement-observation union for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, SettlementOutcomeEnvelope,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::capsule_and_key_forms::{
    CapsuleProduct, SidecarEntryProduct, SingleUseEncapsulatedKeyProduct,
    SingleUsePieceGroupKeyProduct, WrappedPieceGroupKeyProduct,
};
use protocol_products::compatibility_suite::DeploymentHashCardProduct;
use protocol_products::credential_forms::{IssuanceSecretProduct, ParameterSetProduct};
use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::deployment_identity::{DeploymentId, EntitlementId, IntervalIndex};
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, WrapCoinsProduct};
use protocol_products::piece_geometry::GroupIndexProduct;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::DependencyClosurePublicationSummary;

/// Move-only supply-independent `O(1)` per-piece-group derived key material emitted by `DerivePublisherKeys` (`CR-05`, `PC-01`).
#[derive(Debug)]
pub struct DerivedPieceGroupKeyMaterial {
    /// Piece-group index matching the corresponding entry in `DerivePublisherKeysInput::target_group_indices`.
    pub group_index: GroupIndexProduct,
    /// Public per-group KEM capsule product.
    pub capsule: CapsuleProduct,
    /// Move-only single-use encapsulated key product.
    pub encapsulated_key: SingleUseEncapsulatedKeyProduct,
    /// Move-only single-use symmetric piece-group key product.
    pub piece_group_key: SingleUsePieceGroupKeyProduct,
    /// Wrapped piece-group key product for header-sidecar storage.
    pub wrapped_piece_group_key: WrappedPieceGroupKeyProduct,
    /// Header-sidecar entry binding the capsule and wrapped key.
    pub sidecar_entry: SidecarEntryProduct,
    /// Optional move-only single-use wrap coins derived for this group.
    pub wrap_coins: Option<WrapCoinsProduct>,
}

/// Move-only output of explicit publisher Option H1 `KMAC256` key derivation (`CR-05`, `PC-01`).
#[derive(Debug)]
pub struct DerivePublisherKeysOutput {
    /// Committed deployment identifier allocated for this derivation.
    pub deployment_id: DeploymentId,
    /// Secret-free commit receipt proving consumption of the single-use deployment allocation.
    pub deployment_allocation_receipt: SingleUseCommitReceipt,
    /// Derived public deployment credential parameter set.
    pub parameter_set: ParameterSetProduct,
    /// Move-only derived deployment credential issuance secret.
    pub issuance_secret: IssuanceSecretProduct,
    /// Per-group derived key material ordered 1-to-1 with `target_group_indices`.
    pub derived_group_keys: Vec<DerivedPieceGroupKeyMaterial>,
    /// Optional durable settlement outcome envelope.
    pub settlement_outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Output of explicit-publisher authenticated deployment publication (`PC-01`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishDeploymentOutput {
    /// Authenticated deployment hash card registered on publication.
    pub deployment_hash_card: DeploymentHashCardProduct,
    /// Registered header-sidecar entries in deterministic slot order.
    pub registered_sidecar_entries: Vec<SidecarEntryProduct>,
    /// Seeded ciphertext swarm locators in deterministic slot order.
    pub seeded_ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Seeded verification sidecar swarm locators in deterministic slot order.
    pub seeded_sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Summary of verified-present and newly bootstrapped First Finder escrow dependencies.
    pub closure_summary: DependencyClosurePublicationSummary,
    /// Optional durable settlement outcome envelope.
    pub settlement_outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Output of `FF-09` First Finder transitive dependency-closure bootstrap (`FF-09`, `PC-02`, `CR-05`, `LC-03`, `LI-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapDependencyClosureOutput {
    /// Parent deployment identifier whose transitive dependency closure was bootstrapped.
    pub parent_deployment_id: DeploymentId,
    /// Already swarm-native dependency deployment identifiers verified present.
    pub verified_present_deployments: Vec<DeploymentId>,
    /// Newly bootstrapped First Finder escrow deployment hash cards in topological order.
    pub bootstrapped_escrow_hash_cards: Vec<DeploymentHashCardProduct>,
    /// Seeded ciphertext swarm locators for bootstrapped escrow dependencies.
    pub seeded_ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Seeded verification sidecar swarm locators for bootstrapped escrow dependencies.
    pub seeded_sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Optional durable settlement outcome envelope.
    pub settlement_outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Output of `R10` dynamic unbounded supply pricing and discretionary entitlement mint delivery (`R10`, `LC-03`, `LI-01`, `PC-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetDynamicPricingAndMintOutput {
    /// Registered deployment identifier from which the entitlement was minted.
    pub deployment_id: DeploymentId,
    /// Minted entitlement identifier.
    pub entitlement_id: EntitlementId,
    /// Interval index of the minted entitlement.
    pub interval_index: IntervalIndex,
    /// Recipient encrypted credential envelope product.
    pub recipient_envelope: EnvelopeProduct,
    /// Public delivery statement binding the mint issuance.
    pub delivery_statement: DeliveryStatementProduct,
    /// Delivery proof attesting to the mint issuance.
    pub delivery_proof: DeliveryProofProduct,
    /// Optional durable settlement outcome envelope.
    pub settlement_outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Unified move-only stage output union partitioned 1-to-1 with [`crate::declaration::PublishStageOperationKind`] (`CR-05`, `FF-09`, `LC-03`, `LI-01`, `PC-01`, `PC-02`, `PC-03`, `R10`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, FF-09, PC-01, PC-02, R10, BRANCH-OUTPUT-OPERATION-MAPPING
/// // Contract: PublishStageOutput::operation maps every closed output variant onto its matching PublishStageOperationKind variant.
/// // Arrange: construct all four PublishStageOutput variants via test-support builders.
/// // Act: invoke operation() on each variant.
/// // Assert: the four projected operation kinds equal [DerivePublisherKeys, PublishDeployment, BootstrapDependencyClosure, SetDynamicPricingAndMint].
/// # #[cfg(feature = "test-support")]
/// # fn run() {
/// use publish_stage_port::declaration::PublishStageOperationKind;
/// use publish_stage_port::port::{
///     BootstrapDependencyClosureOutputOverrides, DerivePublisherKeysOutputOverrides,
///     PublishDeploymentOutputOverrides, PublishStageOutput,
///     SetDynamicPricingAndMintOutputOverrides, build_bootstrap_dependency_closure_output,
///     build_derive_publisher_keys_output, build_publish_deployment_output,
///     build_set_dynamic_pricing_and_mint_output,
/// };
///
/// // Arrange
/// let outputs = [
///     PublishStageOutput::DerivePublisherKeys(Box::new(build_derive_publisher_keys_output(
///         DerivePublisherKeysOutputOverrides::default(),
///     ))),
///     PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
///         PublishDeploymentOutputOverrides::default(),
///     ))),
///     PublishStageOutput::BootstrapDependencyClosure(Box::new(
///         build_bootstrap_dependency_closure_output(
///             BootstrapDependencyClosureOutputOverrides::default(),
///         ),
///     )),
///     PublishStageOutput::SetDynamicPricingAndMint(Box::new(
///         build_set_dynamic_pricing_and_mint_output(
///             SetDynamicPricingAndMintOutputOverrides::default(),
///         ),
///     )),
/// ];
///
/// // Act
/// let operations = outputs.map(|out| out.operation());
///
/// // Assert
/// assert_eq!(
///     operations,
///     [
///         PublishStageOperationKind::DerivePublisherKeys,
///         PublishStageOperationKind::PublishDeployment,
///         PublishStageOperationKind::BootstrapDependencyClosure,
///         PublishStageOperationKind::SetDynamicPricingAndMint,
///     ]
/// );
/// # }
/// # #[cfg(feature = "test-support")]
/// # run();
/// ```
#[derive(Debug)]
pub enum PublishStageOutput {
    /// Output of explicit publisher key derivation.
    DerivePublisherKeys(Box<DerivePublisherKeysOutput>),
    /// Output of authenticated explicit-publisher deployment publication.
    PublishDeployment(Box<PublishDeploymentOutput>),
    /// Output of First Finder dependency-closure bootstrap.
    BootstrapDependencyClosure(Box<BootstrapDependencyClosureOutput>),
    /// Output of dynamic unbounded supply pricing and entitlement mint delivery.
    SetDynamicPricingAndMint(Box<SetDynamicPricingAndMintOutput>),
}

/// Closed four-arm external settlement observation returned by [`super::interface::IPublishStagePort::observe_settlement`] for lapsed-lease reconciliation.
///
/// # Examples
///
/// ```
/// // Covers: PC-01, FF-09, BRANCH-SETTLEMENT-OBSERVATION-SETTLED, BRANCH-SETTLEMENT-OBSERVATION-UNSETTLED
/// // Contract: PublishStageSettlementObservation::is_settled returns true for DefinitiveRefusal and false for NoEffectRecorded and IndeterminateUnqueryable.
/// // Arrange: construct an ObservedSettlementOutcome for DefinitiveRefusal alongside NoEffectRecorded and IndeterminateUnqueryable.
/// // Act: query is_settled() across all three observations.
/// // Assert: DefinitiveRefusal returns true; NoEffectRecorded and IndeterminateUnqueryable return false.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, FencingTokenConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
///     ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
///     ObservedSettlementFactKind, ObservedSettlementOutcome,
///     ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
/// };
/// use publish_stage_port::port::PublishStageSettlementObservation;
///
/// // Arrange
/// let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
///     sequence: 1_u64,
/// })?;
/// let service_settlement = ObservedServiceSettlement::try_new(
///     ObservedServiceSettlementConstructorParams {
///         fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
///         observed_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///         observed_fact_bytes: b"policy_refused".to_vec(),
///     },
/// )?;
/// let outcome = ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
///     record_version: SettlementOutcomeRecordVersion::V1,
///     fencing_token,
///     settled_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///     observation: service_settlement,
/// })?;
/// let refusal = PublishStageSettlementObservation::DefinitiveRefusal(outcome);
/// let no_effect = PublishStageSettlementObservation::NoEffectRecorded;
/// let indeterminate = PublishStageSettlementObservation::IndeterminateUnqueryable;
///
/// // Act
/// let refusal_settled = refusal.is_settled();
/// let no_effect_settled = no_effect.is_settled();
/// let indeterminate_settled = indeterminate.is_settled();
///
/// // Assert
/// assert!(refusal_settled);
/// assert!(!no_effect_settled);
/// assert!(!indeterminate_settled);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub enum PublishStageSettlementObservation {
    /// External publication or dependency-closure effect settled with confirmed output.
    Settled(PublishStageOutput),
    /// External service confirmed a definitive refusal recorded strictly as data-only settlement facts (zero stored errors or error codes).
    DefinitiveRefusal(ObservedSettlementOutcome),
    /// External service confirms no effect was recorded for the queried key.
    NoEffectRecorded,
    /// External service cannot conclusively query settlement state by identity.
    IndeterminateUnqueryable,
}
