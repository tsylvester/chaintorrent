//! Dynamically dispatchable [`IChainPort`] trait and named two-arm return and `Send` future aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::error::{ChainError, ServiceDeclarationRefusal};

use super::interface_catalog_and_proofs::{
    EstimateFeeAndResourcesOutput, EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
    ReadAccountAndEnvelopeKeysOutput, ReadAccountAndEnvelopeKeysParams,
    ReadAccountAndEnvelopeKeysPayload, ReadAssetSupplyAndParameterSetsOutput,
    ReadAssetSupplyAndParameterSetsParams, ReadAssetSupplyAndParameterSetsPayload,
    ReadDeploymentAndLocatorsOutput, ReadDeploymentAndLocatorsParams,
    ReadDeploymentAndLocatorsPayload, ReadEntitlementTransitionsAndLocksOutput,
    ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
    ReadGrantRequestsBatchOutput, ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload,
    RecoverArchiveEnvelopeOutput, RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload,
    VerifyStateAndEventProofsOutput, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};
use super::interface_core_ops::{
    CurrentSettlementReferenceOutput, CurrentSettlementReferenceParams,
    CurrentSettlementReferencePayload, EvaluateAuthorizationBatchOutput,
    EvaluateAuthorizationBatchParams, EvaluateAuthorizationBatchPayload,
    EvaluateAuthorizationOutput, EvaluateAuthorizationParams, EvaluateAuthorizationPayload,
    InspectReferenceTierOutput, InspectReferenceTierParams, InspectReferenceTierPayload,
    ReadServiceDeclarationOutput, ReadServiceDeclarationParams, ReadServiceDeclarationPayload,
};

/// Direct two-arm pre-fold return type for [`IChainPort::read_service_declaration`].
pub type ReadServiceDeclarationReturn =
    Result<ReadServiceDeclarationOutput, ServiceDeclarationRefusal>;

/// Heap-allocated `Send` future type for [`IChainPort::read_service_declaration`].
pub type ReadServiceDeclarationFuture<'a> =
    Pin<Box<dyn Future<Output = ReadServiceDeclarationReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::current_settlement_reference`].
pub type CurrentSettlementReferenceReturn = Result<CurrentSettlementReferenceOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::current_settlement_reference`].
pub type CurrentSettlementReferenceFuture<'a> =
    Pin<Box<dyn Future<Output = CurrentSettlementReferenceReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::inspect_reference_tier`].
pub type InspectReferenceTierReturn = Result<InspectReferenceTierOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::inspect_reference_tier`].
pub type InspectReferenceTierFuture<'a> =
    Pin<Box<dyn Future<Output = InspectReferenceTierReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::evaluate_authorization`].
pub type EvaluateAuthorizationReturn = Result<EvaluateAuthorizationOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::evaluate_authorization`].
pub type EvaluateAuthorizationFuture<'a> =
    Pin<Box<dyn Future<Output = EvaluateAuthorizationReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::evaluate_authorization_batch`].
pub type EvaluateAuthorizationBatchReturn = Result<EvaluateAuthorizationBatchOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::evaluate_authorization_batch`].
pub type EvaluateAuthorizationBatchFuture<'a> =
    Pin<Box<dyn Future<Output = EvaluateAuthorizationBatchReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::read_deployment_and_locators`].
pub type ReadDeploymentAndLocatorsReturn = Result<ReadDeploymentAndLocatorsOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::read_deployment_and_locators`].
pub type ReadDeploymentAndLocatorsFuture<'a> =
    Pin<Box<dyn Future<Output = ReadDeploymentAndLocatorsReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::read_asset_supply_and_parameter_sets`].
pub type ReadAssetSupplyAndParameterSetsReturn =
    Result<ReadAssetSupplyAndParameterSetsOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::read_asset_supply_and_parameter_sets`].
pub type ReadAssetSupplyAndParameterSetsFuture<'a> =
    Pin<Box<dyn Future<Output = ReadAssetSupplyAndParameterSetsReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::read_entitlement_transitions_and_locks`].
pub type ReadEntitlementTransitionsAndLocksReturn =
    Result<ReadEntitlementTransitionsAndLocksOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::read_entitlement_transitions_and_locks`].
pub type ReadEntitlementTransitionsAndLocksFuture<'a> =
    Pin<Box<dyn Future<Output = ReadEntitlementTransitionsAndLocksReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::read_grant_requests_batch`].
pub type ReadGrantRequestsBatchReturn = Result<ReadGrantRequestsBatchOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::read_grant_requests_batch`].
pub type ReadGrantRequestsBatchFuture<'a> =
    Pin<Box<dyn Future<Output = ReadGrantRequestsBatchReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::read_account_and_envelope_keys`].
pub type ReadAccountAndEnvelopeKeysReturn = Result<ReadAccountAndEnvelopeKeysOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::read_account_and_envelope_keys`].
pub type ReadAccountAndEnvelopeKeysFuture<'a> =
    Pin<Box<dyn Future<Output = ReadAccountAndEnvelopeKeysReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::verify_state_and_event_proofs`].
pub type VerifyStateAndEventProofsReturn = Result<VerifyStateAndEventProofsOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::verify_state_and_event_proofs`].
pub type VerifyStateAndEventProofsFuture<'a> =
    Pin<Box<dyn Future<Output = VerifyStateAndEventProofsReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::recover_archive_envelope`].
pub type RecoverArchiveEnvelopeReturn = Result<RecoverArchiveEnvelopeOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::recover_archive_envelope`].
pub type RecoverArchiveEnvelopeFuture<'a> =
    Pin<Box<dyn Future<Output = RecoverArchiveEnvelopeReturn> + Send + 'a>>;

/// Direct two-arm return type for [`IChainPort::estimate_fee_and_resources`].
pub type EstimateFeeAndResourcesReturn = Result<EstimateFeeAndResourcesOutput, ChainError>;

/// Heap-allocated `Send` future type for [`IChainPort::estimate_fee_and_resources`].
pub type EstimateFeeAndResourcesFuture<'a> =
    Pin<Box<dyn Future<Output = EstimateFeeAndResourcesReturn> + Send + 'a>>;

/// Cohesive `dyn`-compatible read-only chain ledger, proof-verification, archive-recovery, and fee/resource-estimation port trait across Stage-1 `Base` and Stage-2 `Chain_PQ` (`LC-01`..`LC-13`, `FF-04`, `CD-04`, `LI-01`, `R10`, `BS20`, `BS36`).
///
/// Every implementer provides all thirteen methods whole aligned bijectively with [`crate::declaration::ChainOperation`], enforces its constructed handle's [`crate::declaration::ChainAccessScope`], executes each process-boundary call under its declared settings deadline and bounded transient-only retry schedule without blocking async worker threads or holding lock guards across `.await`, and never mutates on-chain state or consumes [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] custody.
///
/// # Examples
///
/// ```
/// // Covers: LC-01, LC-02, LC-03, LC-04, LC-05, LC-07, LC-08, LC-09, LC-10, LC-11, LC-13, FF-04, CD-04, LI-01, R10, BS20, BS36
/// // Contract: IChainPort is strictly dyn-compatible (Send + Sync, &dyn IChainPort, Box<dyn IChainPort>, Arc<dyn IChainPort>) across all thirteen operations, separates pre-fold ServiceDeclarationRefusal from post-admission ChainError, and accepts borrowed ResourceEstimationTarget payloads without consuming custody.
/// // Arrange: a minimal Send + Sync IChainPort implementer behind Arc<dyn IChainPort>, validated Base pre-fold/post-admission params and payloads, and a ResourceEstimationTarget::UnsignedIntentCall target.
/// // Act: dispatch read_service_declaration, current_settlement_reference, and estimate_fee_and_resources through &dyn IChainPort and poll each ready Send future.
/// // Assert: read_service_declaration surfaces ServiceDeclarationRefusal (TlsProfileRejected), while current_settlement_reference and estimate_fee_and_resources surface ChainError (UnselectedMember) preserving exact operation identities.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::num::NonZeroU64;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use chain_port::declaration::{
///     BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, ChainAccessScope, ChainOperation,
///     ChainStagePlanParams, NonArchiveChainOperation, ResourceEstimationInputForm,
///     ValidatedBaseOperationScopeParams, ValidatedBaseStagePricingAndHashCard,
///     ValidatedChainAccessScopeParams, ValidatedChainContractBinding,
///     ValidatedChainStagePlanBinding, ValidatedChainStagePlanParams,
///     ValidatedOperationIncludedScope, ValidatedOperationsAndNamespaces,
///     VerifiedBaseOperationScope,
/// };
/// use chain_port::error::{
///     ChainDisposition, ChainError, ChainValidErrorParams, ChainValidFailureEnvelope,
///     ServiceDeclarationFailureKind, ServiceDeclarationRefusal, ValidServiceDeclarationFailure,
///     ValidServiceDeclarationRefusalParams,
/// };
/// use chain_port::ledger_views::{
///     ChainIdentifier, ChainReadObservationContext, SettlementHeaderRoots,
///     SettlementHeaderRootsConstructorParams, SettlementReference,
///     ValidatedChainReadObservationContextParams, ValidatedSettlementReferenceParams,
///     VerifiedReferenceObservationClock, VerifiedReferenceObservationClockConstructorParams,
/// };
/// use chain_port::port::{
///     CurrentSettlementReferenceFuture, CurrentSettlementReferenceParams,
///     CurrentSettlementReferencePayload, EstimateFeeAndResourcesFuture,
///     EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
///     EvaluateAuthorizationBatchFuture, EvaluateAuthorizationBatchParams,
///     EvaluateAuthorizationBatchPayload, EvaluateAuthorizationFuture, EvaluateAuthorizationParams,
///     EvaluateAuthorizationPayload, IChainPort, InspectReferenceTierFuture,
///     InspectReferenceTierParams, InspectReferenceTierPayload, ReadAccountAndEnvelopeKeysFuture,
///     ReadAccountAndEnvelopeKeysParams, ReadAccountAndEnvelopeKeysPayload,
///     ReadAssetSupplyAndParameterSetsFuture, ReadAssetSupplyAndParameterSetsParams,
///     ReadAssetSupplyAndParameterSetsPayload, ReadDeploymentAndLocatorsFuture,
///     ReadDeploymentAndLocatorsParams, ReadDeploymentAndLocatorsPayload,
///     ReadEntitlementTransitionsAndLocksFuture, ReadEntitlementTransitionsAndLocksParams,
///     ReadEntitlementTransitionsAndLocksPayload, ReadGrantRequestsBatchFuture,
///     ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload, ReadServiceDeclarationFuture,
///     ReadServiceDeclarationParams, ReadServiceDeclarationPayload, RecoverArchiveEnvelopeFuture,
///     RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload, ResourceEstimationTarget,
///     VerifyStateAndEventProofsFuture, VerifyStateAndEventProofsParams,
///     VerifyStateAndEventProofsPayload,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Eip155Caip2ChainId, IntentActionKind, IntentNonce, IntentNonceConstructorParams,
///     ValidatedEip155Caip2ChainIdParams,
/// };
/// use protocol_products::key_commitment::{
///     ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
/// };
///
/// struct DocExamplePort;
///
/// fn refused_op(operation: ChainOperation) -> ChainError {
///     ChainError::from_valid(ChainValidErrorParams {
///         envelope: ChainValidFailureEnvelope::UnselectedMember {
///             member: Some(ChainIdentifier::Base),
///             operation,
///             identifier: ChainIdentifier::Base,
///             recovered_input: None,
///         },
///         observation_context: None,
///     })
/// }
///
/// impl IChainPort for DocExamplePort {
///     fn read_service_declaration<'a>(&'a self, _params: ReadServiceDeclarationParams, _payload: ReadServiceDeclarationPayload) -> ReadServiceDeclarationFuture<'a> {
///         Box::pin(std::future::ready(Err(ServiceDeclarationRefusal::from_valid(
///             ValidServiceDeclarationRefusalParams {
///                 failure: ValidServiceDeclarationFailure::TlsProfileRejected {
///                     chain_identifier: ChainIdentifier::Base,
///                     expected_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///                 },
///                 member_source: None,
///             },
///         ))))
///     }
///     fn current_settlement_reference<'a>(&'a self, _params: CurrentSettlementReferenceParams, _payload: CurrentSettlementReferencePayload) -> CurrentSettlementReferenceFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::CurrentSettlementReference))))
///     }
///     fn inspect_reference_tier<'a>(&'a self, _params: InspectReferenceTierParams, _payload: InspectReferenceTierPayload) -> InspectReferenceTierFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::InspectReferenceTier))))
///     }
///     fn evaluate_authorization<'a>(&'a self, _params: EvaluateAuthorizationParams, _payload: EvaluateAuthorizationPayload) -> EvaluateAuthorizationFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::EvaluateAuthorization))))
///     }
///     fn evaluate_authorization_batch<'a>(&'a self, _params: EvaluateAuthorizationBatchParams, _payload: EvaluateAuthorizationBatchPayload) -> EvaluateAuthorizationBatchFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::EvaluateAuthorizationBatch))))
///     }
///     fn read_deployment_and_locators<'a>(&'a self, _params: ReadDeploymentAndLocatorsParams, _payload: ReadDeploymentAndLocatorsPayload) -> ReadDeploymentAndLocatorsFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::ReadDeploymentAndLocators))))
///     }
///     fn read_asset_supply_and_parameter_sets<'a>(&'a self, _params: ReadAssetSupplyAndParameterSetsParams, _payload: ReadAssetSupplyAndParameterSetsPayload) -> ReadAssetSupplyAndParameterSetsFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::ReadAssetSupplyAndParameterSets))))
///     }
///     fn read_entitlement_transitions_and_locks<'a>(&'a self, _params: ReadEntitlementTransitionsAndLocksParams, _payload: ReadEntitlementTransitionsAndLocksPayload) -> ReadEntitlementTransitionsAndLocksFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::ReadEntitlementTransitionsAndLocks))))
///     }
///     fn read_grant_requests_batch<'a>(&'a self, _params: ReadGrantRequestsBatchParams, _payload: ReadGrantRequestsBatchPayload) -> ReadGrantRequestsBatchFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::ReadGrantRequestsBatch))))
///     }
///     fn read_account_and_envelope_keys<'a>(&'a self, _params: ReadAccountAndEnvelopeKeysParams, _payload: ReadAccountAndEnvelopeKeysPayload) -> ReadAccountAndEnvelopeKeysFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::ReadAccountAndEnvelopeKeys))))
///     }
///     fn verify_state_and_event_proofs<'a>(&'a self, _params: VerifyStateAndEventProofsParams, _payload: VerifyStateAndEventProofsPayload) -> VerifyStateAndEventProofsFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::VerifyStateAndEventProofs))))
///     }
///     fn recover_archive_envelope<'a>(&'a self, _params: RecoverArchiveEnvelopeParams, _payload: RecoverArchiveEnvelopePayload) -> RecoverArchiveEnvelopeFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::RecoverArchiveEnvelope))))
///     }
///     fn estimate_fee_and_resources<'a>(&'a self, _params: EstimateFeeAndResourcesParams, _payload: EstimateFeeAndResourcesPayload<'a>) -> EstimateFeeAndResourcesFuture<'a> {
///         Box::pin(std::future::ready(Err(refused_op(ChainOperation::EstimateFeeAndResources))))
///     }
/// }
///
/// fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
///     let waker = Waker::noop();
///     let mut cx = Context::from_waker(waker);
///     match future.as_mut().poll(&mut cx) {
///         Poll::Ready(value) => value,
///         Poll::Pending => unreachable!("ready fixture future completes on first poll"),
///     }
/// }
///
/// fn base_plan(target_operation: NonArchiveChainOperation, caip2: Eip155Caip2ChainId) -> ChainStagePlanParams {
///     let operation_scope = VerifiedBaseOperationScope::from_validated(ValidatedBaseOperationScopeParams {
///         caip2_chain_id: caip2,
///         allowlisted_contracts: None,
///         operation_and_scope: ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
///             target_operation,
///             additional_operations: BTreeSet::new(),
///         },
///     });
///     ChainStagePlanParams::from_validated(ValidatedChainStagePlanParams {
///         chain_binding: ValidatedChainStagePlanBinding::Base {
///             operation_scope,
///             pricing_and_hash_card: ValidatedBaseStagePricingAndHashCard::Unpriced {
///                 minimum_tier: SettlementTierIdentifier::Soft,
///                 expected_hash_card_form: Some(BaseUnpricedHashCardForm::PublicRightsHolder),
///             },
///             expected_verifier_form: None,
///             expected_archive_envelope_form: Some(BaseRecipientArchiveEnvelopeForm::C12MpCat5AssetMlwe),
///         },
///         expected_content_terms_form: None,
///         expected_payment_asset_form: None,
///         observation_correlation_scope: None,
///     })
/// }
///
/// // Arrange
/// let port: Arc<dyn IChainPort> = Arc::new(DocExamplePort);
/// let eip155 = Eip155Caip2ChainId::from_validated(ValidatedEip155Caip2ChainIdParams {
///     chain_id: NonZeroU64::new(8_453).ok_or("non-zero chain id")?,
/// });
/// let caip2: Caip2ChainId = eip155.clone().into_caip2_chain_id();
/// let scope = ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
///     contract_binding: ValidatedChainContractBinding::Base {
///         caip2_chain_id: eip155.clone(),
///         allowlisted_contracts: None,
///     },
///     operations_and_namespaces: ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
///         primary_operation: NonArchiveChainOperation::ReadServiceDeclaration,
///         additional_operations: BTreeSet::new(),
///     },
/// });
/// let roots = SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
///     block_hash: [0x11_u8; 32],
///     state_root: [0x22_u8; 32],
/// })?;
/// let reference = SettlementReference::from_validated(ValidatedSettlementReferenceParams {
///     chain_id_number: NonZeroU64::new(8_453).ok_or("non-zero chain id")?,
///     block_height: 100,
///     settlement_tier: SettlementTierIdentifier::Soft,
///     block_timestamp_unix_seconds: NonZeroU64::new(1_700_000_000).ok_or("non-zero ts")?,
///     header_roots: roots,
/// });
/// let clock = VerifiedReferenceObservationClock::try_new(
///     VerifiedReferenceObservationClockConstructorParams {
///         settlement_reference: reference,
///         observed_at_unix_millis: 1_700_000_060_000,
///     },
/// )?;
/// let observation_context = ChainReadObservationContext::from_validated(
///     ValidatedChainReadObservationContextParams {
///         observation_clock: clock,
///         stage_idempotency_key: None,
///         fencing_token: None,
///         input_fingerprint: None,
///     },
/// );
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x41_u8; 20] }),
/// })?;
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 1,
/// })?;
///
/// // Act
/// let decl_res = poll_ready(port.read_service_declaration(
///     ReadServiceDeclarationParams {
///         expected_chain: ChainIdentifier::Base,
///         required_access_scope: scope,
///         release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
///         expected_tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///         target_minimum_tier: SettlementTierIdentifier::Soft,
///     },
///     ReadServiceDeclarationPayload {
///         expected_caip2_chain_id: caip2.clone(),
///         release_compatibility_set: None,
///         active_tls_profile: None,
///         observed_now_unix_seconds: 1_700_000_060,
///     },
/// ));
/// let ref_res = poll_ready(port.current_settlement_reference(
///     CurrentSettlementReferenceParams {
///         plan_params: base_plan(
///             NonArchiveChainOperation::CurrentSettlementReference,
///             eip155.clone(),
///         ),
///         target_tier: SettlementTierIdentifier::Soft,
///     },
///     CurrentSettlementReferencePayload { observation_context },
/// ));
/// let est_res = poll_ready(port.estimate_fee_and_resources(
///     EstimateFeeAndResourcesParams {
///         plan_params: base_plan(NonArchiveChainOperation::EstimateFeeAndResources, eip155),
///         input_form: ResourceEstimationInputForm::UnsignedIntentTranscript(
///             ChainIdentifier::Base
///                 .chain_forms_identifier()
///                 .intent_transcript_form(),
///         ),
///         is_priced_settlement: false,
///     },
///     EstimateFeeAndResourcesPayload {
///         observation_context,
///         reference,
///         target: ResourceEstimationTarget::UnsignedIntentCall {
///             action_kind: IntentActionKind::Deliver,
///             caip2_chain_id: caip2,
///             acting_principal: principal.clone(),
///             target_contract: principal,
///             intent_nonce,
///             call_payload_bytes: vec![0xAA_u8; 4],
///         },
///     },
/// ));
///
/// // Assert
/// let decl_err = decl_res.err().ok_or("expected ServiceDeclarationRefusal")?;
/// assert_eq!(
///     decl_err,
///     ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
///         failure: ValidServiceDeclarationFailure::TlsProfileRejected {
///             chain_identifier: ChainIdentifier::Base,
///             expected_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///         },
///         member_source: None,
///     })
/// );
/// assert_eq!(
///     decl_err.failure_kind(),
///     ServiceDeclarationFailureKind::TlsProfileRejected
/// );
/// let ref_err = ref_res.err().ok_or("expected ChainError")?;
/// assert_eq!(
///     ref_err,
///     ChainError::from_valid(ChainValidErrorParams {
///         envelope: ChainValidFailureEnvelope::UnselectedMember {
///             member: Some(ChainIdentifier::Base),
///             operation: ChainOperation::CurrentSettlementReference,
///             identifier: ChainIdentifier::Base,
///             recovered_input: None,
///         },
///         observation_context: None,
///     })
/// );
/// assert_eq!(ref_err.disposition(), ChainDisposition::ValueRefusal);
/// assert_eq!(ref_err.operation(), ChainOperation::CurrentSettlementReference);
/// let est_err = est_res.err().ok_or("expected ChainError")?;
/// assert_eq!(
///     est_err,
///     ChainError::from_valid(ChainValidErrorParams {
///         envelope: ChainValidFailureEnvelope::UnselectedMember {
///             member: Some(ChainIdentifier::Base),
///             operation: ChainOperation::EstimateFeeAndResources,
///             identifier: ChainIdentifier::Base,
///             recovered_input: None,
///         },
///         observation_context: None,
///     })
/// );
/// assert_eq!(est_err.disposition(), ChainDisposition::ValueRefusal);
/// assert_eq!(est_err.operation(), ChainOperation::EstimateFeeAndResources);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IChainPort: Send + Sync {
    /// Pre-fold capability and live-head declaration read (`ChainOperation::ReadServiceDeclaration`).
    fn read_service_declaration<'a>(
        &'a self,
        params: ReadServiceDeclarationParams,
        payload: ReadServiceDeclarationPayload,
    ) -> ReadServiceDeclarationFuture<'a>;

    /// Reads the latest monotonic settlement reference satisfying `params.target_tier` (`ChainOperation::CurrentSettlementReference`, `LC-04`).
    fn current_settlement_reference<'a>(
        &'a self,
        params: CurrentSettlementReferenceParams,
        payload: CurrentSettlementReferencePayload,
    ) -> CurrentSettlementReferenceFuture<'a>;

    /// Inspects pricing-tier floors, `τ_soft` freshness, `Hard` destruction finality, and reorganization replacement (`ChainOperation::InspectReferenceTier`, `LC-04`).
    fn inspect_reference_tier<'a>(
        &'a self,
        params: InspectReferenceTierParams,
        payload: InspectReferenceTierPayload,
    ) -> InspectReferenceTierFuture<'a>;

    /// Evaluates one zero-gas `BS36` authorization attempt context at a single settlement snapshot (`ChainOperation::EvaluateAuthorization`).
    fn evaluate_authorization<'a>(
        &'a self,
        params: EvaluateAuthorizationParams,
        payload: EvaluateAuthorizationPayload,
    ) -> EvaluateAuthorizationFuture<'a>;

    /// Evaluates a bounded `1..=256` zero-gas `BS36` authorization batch at one settlement snapshot (`ChainOperation::EvaluateAuthorizationBatch`).
    fn evaluate_authorization_batch<'a>(
        &'a self,
        params: EvaluateAuthorizationBatchParams,
        payload: EvaluateAuthorizationBatchPayload,
    ) -> EvaluateAuthorizationBatchFuture<'a>;

    /// Reads a state-locked deployment record, `LI-01` content terms, pricing policy, and magnet-sufficient locators (`ChainOperation::ReadDeploymentAndLocators`).
    fn read_deployment_and_locators<'a>(
        &'a self,
        params: ReadDeploymentAndLocatorsParams,
        payload: ReadDeploymentAndLocatorsPayload,
    ) -> ReadDeploymentAndLocatorsFuture<'a>;

    /// Reads append-only alias bindings, escrow/claim posture, unbounded supply state, and live/retired parameter sets (`ChainOperation::ReadAssetSupplyAndParameterSets`).
    fn read_asset_supply_and_parameter_sets<'a>(
        &'a self,
        params: ReadAssetSupplyAndParameterSetsParams,
        payload: ReadAssetSupplyAndParameterSetsPayload,
    ) -> ReadAssetSupplyAndParameterSetsFuture<'a>;

    /// Reads single-asset interval state, `CAIP-19` payment locks, and delivery-only reentrancy-guarded transitions (`ChainOperation::ReadEntitlementTransitionsAndLocks`).
    fn read_entitlement_transitions_and_locks<'a>(
        &'a self,
        params: ReadEntitlementTransitionsAndLocksParams,
        payload: ReadEntitlementTransitionsAndLocksPayload,
    ) -> ReadEntitlementTransitionsAndLocksFuture<'a>;

    /// Reads a bounded `0..=256` page of durable grant requests conferring zero decryption authority (`ChainOperation::ReadGrantRequestsBatch`).
    fn read_grant_requests_batch<'a>(
        &'a self,
        params: ReadGrantRequestsBatchParams,
        payload: ReadGrantRequestsBatchPayload,
    ) -> ReadGrantRequestsBatchFuture<'a>;

    /// Reads device-signer registries, Day-1 `ML-DSA-87` anchors, and PoP-verified recipient envelope keys (`ChainOperation::ReadAccountAndEnvelopeKeys`).
    fn read_account_and_envelope_keys<'a>(
        &'a self,
        params: ReadAccountAndEnvelopeKeysParams,
        payload: ReadAccountAndEnvelopeKeysPayload,
    ) -> ReadAccountAndEnvelopeKeysFuture<'a>;

    /// Verifies `Base` receipt-event filters or `< 4 KiB` `Chain_PQ` `CT-JMT-512` state and `receipts_root_64B` event-log proof bundles (`ChainOperation::VerifyStateAndEventProofs`).
    fn verify_state_and_event_proofs<'a>(
        &'a self,
        params: VerifyStateAndEventProofsParams,
        payload: VerifyStateAndEventProofsPayload,
    ) -> VerifyStateAndEventProofsFuture<'a>;

    /// Recovers a settled interval's encrypted credential envelope `E_n` from `Base` calldata/events or `Chain_PQ` `tx_envelope_root_64B` (`ChainOperation::RecoverArchiveEnvelope`).
    fn recover_archive_envelope<'a>(
        &'a self,
        params: RecoverArchiveEnvelopeParams,
        payload: RecoverArchiveEnvelopePayload,
    ) -> RecoverArchiveEnvelopeFuture<'a>;

    /// Estimates `Base` EIP-1559/L1 fees or `Chain_PQ` three-dimensional vector metering and sponsorship bounds without consuming borrowed single-use wrappers (`ChainOperation::EstimateFeeAndResources`).
    fn estimate_fee_and_resources<'a>(
        &'a self,
        params: EstimateFeeAndResourcesParams,
        payload: EstimateFeeAndResourcesPayload<'a>,
    ) -> EstimateFeeAndResourcesFuture<'a>;
}
