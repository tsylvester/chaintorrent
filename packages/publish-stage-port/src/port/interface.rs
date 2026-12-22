//! Cohesive dynamically dispatchable [`IPublishStagePort`] trait, named `Send`-future, return, and trait-object aliases, shared port parameter, settlement-query, pricing, and dependency-closure tracking types, and public re-exports for [`super`].

use std::future::Future;
use std::num::NonZeroU128;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
};
use protocol_products::deployment_identity::{DeploymentId, PaymentAssetId};
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::declaration::PublishStagePlanParams;
use crate::error::PublishStageError;

pub use super::interface_inputs::{
    AbsentEscrowDependencyTarget, BootstrapDependencyClosureInput,
    DependencyClosureBootstrapTarget, DerivePublisherKeysInput, PresentDependencyTarget,
    PublishDeploymentInput, PublishInvocationEnvelope, PublishStageInput, PublishStagePayload,
    SetDynamicPricingAndMintInput,
};
pub use super::interface_outputs::{
    BootstrapDependencyClosureOutput, DerivePublisherKeysOutput, DerivedPieceGroupKeyMaterial,
    PublishDeploymentOutput, PublishStageOutput, PublishStageSettlementObservation,
    SetDynamicPricingAndMintOutput,
};

/// Direct two-arm return type for [`IPublishStagePort::invoke`].
pub type PublishStagePortReturn = Result<PublishStageOutput, PublishStageError>;

/// Heap-allocated `Send` future returned by [`IPublishStagePort::invoke`].
pub type PublishStageCallFuture<'a> =
    Pin<Box<dyn Future<Output = PublishStagePortReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IPublishStagePort::observe_settlement`].
pub type PublishStageSettlementQueryReturn =
    Result<PublishStageSettlementObservation, PublishStageError>;

/// Heap-allocated `Send` future returned by [`IPublishStagePort::observe_settlement`].
pub type PublishStageSettlementQueryFuture<'a> =
    Pin<Box<dyn Future<Output = PublishStageSettlementQueryReturn> + Send + 'a>>;

/// Uniquely owned dynamically dispatchable [`IPublishStagePort`] handle (zero `Arc` or `Rc`).
pub type BoxedPublishStagePort = Box<dyn IPublishStagePort>;

/// Borrowed dynamically dispatchable [`IPublishStagePort`] reference.
pub type DynPublishStagePortRef<'a> = &'a dyn IPublishStagePort;

/// Cohesive, dynamically dispatchable `Send + Sync` write-path publish stage family port executing explicit publisher key derivation (`CR-05`), authenticated deployment publication (`PC-01`, `PC-03`, `LC-03`, `LI-01`, `FF-09`), First Finder dependency-closure bootstrap (`FF-09`, `PC-02`), `R10` dynamic unbounded supply pricing and mint delivery (`R10`), and lapsed-lease settlement observation.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10, BRANCH-ENVELOPE-RESUME-BY-KEY-EMPTY, BRANCH-SETTLEMENT-OBSERVATION-UNSETTLED
/// // Contract: BoxedPublishStagePort composes in a BTreeMap keyed by PublishStageIdentifier, dispatches Send futures from invoke and observe_settlement, and reports IndeterminateUnqueryable as unsettled.
/// // Arrange: a minimal IPublishStagePort implementer stored as BoxedPublishStagePort, a ResumeByKey payload, and a settlement query payload.
/// // Act: look up DynPublishStagePortRef and poll invoke and observe_settlement Send futures to completion.
/// // Assert: ResumeByKey reports None operation with empty single-use inputs, invoke resolves to the expected refusal, and observe_settlement resolves to IndeterminateUnqueryable with is_settled() == false.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, FencingTokenConstructorParams,
///     InputFingerprint, InputFingerprintConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, SuiteKdfIdentifier,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
/// };
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
/// use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
/// use protocol_products::piece_geometry::GroupIndexForm;
/// use publish_stage_port::declaration::{
///     CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PublishKeyHierarchyForm,
///     PublishKeyHierarchyFormConstructorParams, PublishStageFinalityMode, PublishStageIdentifier,
///     PublishStageOperationKind, PublishStagePlanParams, PublishStagePlanParamsConstructorParams,
///     SupplyIssuancePolicy,
/// };
/// use publish_stage_port::error::{
///     PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
///     PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
///     PublishStageRecoveryAction,
/// };
/// use publish_stage_port::port::{
///     BoxedPublishStagePort, DynPublishStagePortRef, IPublishStagePort, PublishInvocationEnvelope,
///     PublishStageCallFuture, PublishStagePayload, PublishStagePortParams,
///     PublishStageSettlementObservation, PublishStageSettlementQueryFuture,
///     PublishStageSettlementQueryPayload,
/// };
///
/// struct UnqueryablePort;
///
/// impl IPublishStagePort for UnqueryablePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: PublishStagePortParams,
///         _payload: PublishStagePayload,
///     ) -> PublishStageCallFuture<'a> {
///         Box::pin(async move {
///             Err(PublishStageError::from_pre_effect_refusal(
///                 PreEffectRefusalErrorParams {
///                     disposition: PublishStagePreEffectDisposition::ValueRefusal,
///                     operation: PublishStageOperationKind::PublishDeployment,
///                     failed_capability: PublishStageFailedCapability::IdempotencyCustody,
///                     recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
///                     detail: PublishStagePreEffectRefusalDetail::KeyPayloadMismatch,
///                     unconsumed_single_use_inputs: Vec::new(),
///                 },
///             ))
///         })
///     }
///
///     fn observe_settlement<'a>(
///         &'a self,
///         _params: PublishStagePortParams,
///         _payload: PublishStageSettlementQueryPayload,
///     ) -> PublishStageSettlementQueryFuture<'a> {
///         Box::pin(async move { Ok(PublishStageSettlementObservation::IndeterminateUnqueryable) })
///     }
/// }
///
/// // Arrange
/// let key_hierarchy_form = PublishKeyHierarchyForm::try_new(
///     PublishKeyHierarchyFormConstructorParams {
///         lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
///         kdf_suite: SuiteKdfIdentifier::Kmac256,
///         sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         group_index_form: GroupIndexForm::EvmAbi,
///         piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///         publisher_seed_form: Some(SecretFormDescriptor::PublisherDerivationSeed {
///             declared_byte_length: 64,
///         }),
///     },
/// )?;
/// let plan_params = PublishStagePlanParams::try_new(PublishStagePlanParamsConstructorParams {
///     operation: PublishStageOperationKind::PublishDeployment,
///     chain_namespace: Caip2ChainNamespace::ChainPq,
///     catalog_pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
///     supply_policy: SupplyIssuancePolicy::UnboundedDiscretionary,
///     key_hierarchy_form,
///     content_terms_form: ContentTermsFormDescriptor::RightsHolder,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     dependency_closure_mode: DependencyClosureMode::LeafPackageZeroDependencies,
///     declared_closure_dependency_count: 0,
///     finality_mode: PublishStageFinalityMode::Compensable,
///     admit_crash_repetition: false,
///     require_day_one_pq_key_commitment: true,
/// })?;
/// let port_params = PublishStagePortParams { plan_params };
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///     },
/// )?;
/// let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
///     sequence: 1_u64,
/// })?;
/// let recorded_input_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest {
///         bytes: [0x33_u8; KEYED_DIGEST_BYTE_LENGTH],
///     },
/// })?;
/// let mut ports: BTreeMap<PublishStageIdentifier, BoxedPublishStagePort> = BTreeMap::new();
/// ports.insert(PublishStageIdentifier::ExplicitPublisher, Box::new(UnqueryablePort));
/// let port_ref: DynPublishStagePortRef<'_> = ports[&PublishStageIdentifier::ExplicitPublisher].as_ref();
/// let resume_payload = PublishStagePayload {
///     idempotency_key: idempotency_key.clone(),
///     fencing_token: Some(fencing_token),
///     envelope: PublishInvocationEnvelope::ResumeByKey,
/// };
/// let query_payload = PublishStageSettlementQueryPayload {
///     idempotency_key,
///     fencing_token,
///     recorded_input_fingerprint,
///     target_deployment_id: None,
/// };
/// let expected_err = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
///     disposition: PublishStagePreEffectDisposition::ValueRefusal,
///     operation: PublishStageOperationKind::PublishDeployment,
///     failed_capability: PublishStageFailedCapability::IdempotencyCustody,
///     recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
///     detail: PublishStagePreEffectRefusalDetail::KeyPayloadMismatch,
///     unconsumed_single_use_inputs: Vec::new(),
/// });
///
/// // Act
/// let resume_op = resume_payload.operation();
/// let resume_forms = resume_payload.unconsumed_single_use_input_forms();
/// let mut invoke_fut = port_ref.invoke(port_params, resume_payload);
/// let mut query_fut = port_ref.observe_settlement(port_params, query_payload);
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
/// let invoke_poll = invoke_fut.as_mut().poll(&mut cx);
/// let query_poll = query_fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert_eq!(resume_op, None);
/// assert!(resume_forms.is_empty());
/// match invoke_poll {
///     Poll::Ready(Err(err)) => assert_eq!(err, expected_err),
///     Poll::Ready(Ok(_)) | Poll::Pending => panic!("expected Ready(Err(expected_err))"),
/// }
/// match query_poll {
///     Poll::Ready(Ok(obs @ PublishStageSettlementObservation::IndeterminateUnqueryable)) => {
///         assert!(!obs.is_settled());
///     }
///     Poll::Ready(Ok(_)) | Poll::Ready(Err(_)) | Poll::Pending => {
///         panic!("expected Ready(Ok(IndeterminateUnqueryable))");
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IPublishStagePort: Send + Sync {
    /// Executes explicit publisher key derivation, deployment publication, First Finder dependency-closure bootstrap, or dynamic pricing and mint delivery under either `Fresh` or key-only `ResumeByKey` envelopes.
    fn invoke<'a>(
        &'a self,
        params: PublishStagePortParams,
        payload: PublishStagePayload,
    ) -> PublishStageCallFuture<'a>;

    /// Queries external publication or dependency-closure settlement state under a reclaimed lease's key, fencing token, and input fingerprint for lapsed-lease reconciliation.
    fn observe_settlement<'a>(
        &'a self,
        params: PublishStagePortParams,
        payload: PublishStageSettlementQueryPayload,
    ) -> PublishStageSettlementQueryFuture<'a>;
}

/// Fold-admitted fixed-plan port parameters governing [`IPublishStagePort::invoke`] and [`IPublishStagePort::observe_settlement`] (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStagePortParams {
    /// Fold-admitted publish-stage plan parameters from [`crate::declaration`].
    pub plan_params: PublishStagePlanParams,
}

/// Read-only settlement observation query payload supplied to [`IPublishStagePort::observe_settlement`] during lapsed-lease reconciliation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishStageSettlementQueryPayload {
    /// Narrowed execution-stage idempotency key for the reclaimed lease.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Monotonic reclaimed lease fencing token.
    pub fencing_token: FencingToken,
    /// Keyed input fingerprint recorded when the original lease entered durable store custody.
    pub recorded_input_fingerprint: InputFingerprint,
    /// Optional allocated deployment identifier when known from the recorded publication attempt.
    pub target_deployment_id: Option<DeploymentId>,
}

/// Closed two-arm pricing specification separating `$0.00` public/unpriced publication from strictly positive priced catalog publication (`LC-03`, `R10`).
///
/// # Examples
///
/// ```
/// // Covers: LC-03, R10, BRANCH-PRICING-SPEC-ZERO-PRICE, BRANCH-PRICING-SPEC-PRICED-CATALOG
/// // Contract: PublishPricingSpecification maps ZeroPrice to unpriced/Included and PricedCatalog to priced/Soft.
/// // Arrange: construct ZeroPrice and PricedCatalog with a validated Digest PaymentAssetId and NonZeroU128::MIN unit price.
/// // Act: query is_priced() and minimum_settlement_tier() on both variants.
/// // Assert: ZeroPrice reports false and Included; PricedCatalog reports true and Soft.
/// use std::num::NonZeroU128;
///
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DigestBytes64PaymentAssetView, PaymentAssetId,
///     PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
///     SettlementTierIdentifier,
/// };
/// use publish_stage_port::port::PublishPricingSpecification;
///
/// // Arrange
/// let zero = PublishPricingSpecification::ZeroPrice;
/// let payment_asset = PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
///     form_descriptor: PaymentAssetIdFormDescriptor::Digest,
///     view: PaymentAssetIdView::Digest(DigestBytes64PaymentAssetView {
///         asset_id: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let priced = PublishPricingSpecification::PricedCatalog {
///     payment_asset,
///     unit_price: NonZeroU128::MIN,
/// };
///
/// // Act
/// let zero_priced = zero.is_priced();
/// let zero_tier = zero.minimum_settlement_tier();
/// let catalog_priced = priced.is_priced();
/// let catalog_tier = priced.minimum_settlement_tier();
///
/// // Assert
/// assert!(!zero_priced);
/// assert_eq!(zero_tier, SettlementTierIdentifier::Included);
/// assert!(catalog_priced);
/// assert_eq!(catalog_tier, SettlementTierIdentifier::Soft);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishPricingSpecification {
    /// `$0.00` unpriced publication requiring minimum settlement tier `Included` (`LC-03`, `R10`).
    ZeroPrice,
    /// Strictly positive priced catalog publication pairing a validated [`PaymentAssetId`] with a non-zero unit price and requiring minimum settlement tier `Soft` (`LC-03`, `R10`).
    PricedCatalog {
        /// Validated settlement payment-asset identifier.
        payment_asset: PaymentAssetId,
        /// Strictly positive unit price (zero unit price unrepresentable by type).
        unit_price: NonZeroU128,
    },
}

/// Deterministic topological dependency-closure entry recorded on an explicit deployment publication (`FF-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyClosureEntry {
    /// Universal `CT-MERKLE-512-4K-V1` plaintext root identifying the transitive dependency.
    pub dependency_plaintext_root: MerkleRootProduct,
    /// Known swarm-native deployment identifier if the dependency is already published.
    pub known_deployment_id: Option<DeploymentId>,
    /// Whether an absent dependency requires First Finder escrow bootstrap prior to publication completion.
    pub requires_escrow_bootstrap: bool,
}

/// Summary of verified-present and newly bootstrapped First Finder escrow dependency deployments after `FF-09` publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyClosurePublicationSummary {
    /// Count of transitive dependencies verified already present in the swarm.
    pub verified_present_count: u16,
    /// Deployment identifiers newly bootstrapped under First Finder escrow in deterministic topological order.
    pub bootstrapped_escrow_deployment_ids: Vec<DeploymentId>,
}
