//! Cohesive dynamically dispatchable [`IDeliveryStagePort`] trait, named `Send`-future and two-arm return aliases, fixed-plan [`DeliveryStagePortParams`], and public re-exports for [`super`].

use std::future::Future;
use std::pin::Pin;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;

use crate::declaration::{DeliveryStageFinalityDeclaration, DeliveryStageFormDescriptor};
use crate::error::DeliveryStageError;

pub use super::interface_inputs::{
    ArchiveEnvelopePickupInput, AssetScopeGrantInput, ChainedEnvelopeInput, ClaimLineageInput,
    DeliveryStageFreshInput, DeliveryStageInvocationEnvelope, DeliveryStagePortPayload,
    DeliveryStageResumeByKeyRequest, DeliveryStageSettlementQuery, IssuanceSecretHandoverInput,
    MintDeliveryInput, ParameterSetRetirementInput, ResaleTransferInput, SidecarAdditionInput,
    VoluntaryReplacementInput,
};
pub use super::interface_outputs::{
    ArchiveEnvelopePickupOutput, AssetScopeGrantOutput, ClaimLineageOutput,
    DeliveryStageAbsentStatus, DeliveryStageObservedRefusal, DeliveryStageOutput,
    DeliveryStagePendingStatus, DeliveryStageSagaHookReceipt, DeliveryStageSettledSnapshot,
    DeliveryStageSettlementSnapshot, IssuanceSecretHandoverOutput, MintDeliveryOutput,
    ParameterSetRetirementOutput, ResaleTransferOutput, SidecarAdditionOutput,
    VoluntaryReplacementOutput,
};

/// Direct two-arm port invocation outcome returning move-only [`DeliveryStageOutput`] or uniquely owned, thread-safe, move-only [`DeliveryStageError`].
pub type DeliveryStagePortReturn = Result<DeliveryStageOutput, DeliveryStageError>;

/// Heap-allocated sendable future returned by [`IDeliveryStagePort::invoke`].
pub type DeliveryStagePortFuture<'a> =
    Pin<Box<dyn Future<Output = DeliveryStagePortReturn> + Send + 'a>>;

/// Direct two-arm read-only settlement observation outcome for lapsed-lease reconciliation.
pub type DeliveryStageSettlementQueryReturn =
    Result<DeliveryStageSettlementSnapshot, DeliveryStageError>;

/// Heap-allocated sendable future returned by [`IDeliveryStagePort::inspect_settlement`].
pub type DeliveryStageSettlementQueryFuture<'a> =
    Pin<Box<dyn Future<Output = DeliveryStageSettlementQueryReturn> + Send + 'a>>;

/// Fixed-plan port parameters governing [`IDeliveryStagePort::invoke`] and [`IDeliveryStagePort::inspect_settlement`] (`CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-03, LC-05, LC-11
/// // Contract: DeliveryStagePortParams binds selected_form, release_form, compatibility_statement_form, expected_verifier_form, finality, and enforces_delivery_only_ownership_guard with Copy and total Ord ordering.
/// // Arrange: a validated ChainPq MintDeliveryForm and a Terminal DeliveryStageFinalityDeclaration.
/// // Act: construct two DeliveryStagePortParams values differing only in enforces_delivery_only_ownership_guard and compare them via Ord.
/// // Assert: DeliveryStagePortParams is Copy, keeps expected_verifier_form aligned with Lnp22VeCat5RegimeB, and orders false strictly before true.
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use delivery_stage_port::declaration::{
///     DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclaration,
///     DeliveryStageFinalityDeclarationConstructorParams, DeliveryStageFinalityMode,
///     DeliveryStageFormDescriptor, DeliveryStageRefusalCapability, MintDeliveryForm,
///     MintDeliveryFormConstructorParams,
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
/// let finality =
///     DeliveryStageFinalityDeclaration::try_new(DeliveryStageFinalityDeclarationConstructorParams {
///         finality_mode: DeliveryStageFinalityMode::Terminal,
///         crash_repetition: DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
///         refusal_capability: DeliveryStageRefusalCapability::PreEffectOnly,
///         declares_idempotent_finalizer: false,
///         declares_idempotent_compensation: false,
///         execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     })?;
/// let unguarded = DeliveryStagePortParams {
///     selected_form: DeliveryStageFormDescriptor::Mint(mint_form),
///     release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     expected_verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
///     finality,
///     enforces_delivery_only_ownership_guard: false,
/// };
/// let guarded = DeliveryStagePortParams {
///     enforces_delivery_only_ownership_guard: true,
///     ..unguarded
/// };
///
/// // Act
/// let copied = guarded;
///
/// // Assert
/// assert_eq!(guarded, copied);
/// assert_eq!(copied.expected_verifier_form, Some(VerifierForm::Lnp22VeCat5RegimeB));
/// assert!(unguarded < copied);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStagePortParams {
    /// Validated closed delivery-operation form descriptor from [`crate::declaration`].
    pub selected_form: DeliveryStageFormDescriptor,
    /// Admitted release compatibility-set form (`DualStage` or `PostQuantumOnly`).
    pub release_form: ReleaseCompatibilitySetFormDescriptor,
    /// Admitted compatibility-statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Bound on-chain `AdapterRegistry` [`VerifierForm`] on proof-bearing operations, or `None` on proof-free archive pickup and non-replacement claim-lineage modes (`CD-03`).
    pub expected_verifier_form: Option<VerifierForm>,
    /// Validated `Compensable`, `Terminal`, or `Resumable` finality declaration (`LC-05`, `LC-11`).
    pub finality: DeliveryStageFinalityDeclaration,
    /// Plan-admitted `LC-11` guard enforcing delivery-only ownership transitions, disabled standard transfers/approvals, and reentrancy-guarded post-finality receiver callbacks.
    pub enforces_delivery_only_ownership_guard: bool,
}

/// Cohesive, dynamically dispatchable `Send + Sync` write-path delivery stage family port authoring `issue` mint, `reissue` resale, asset-scope grant, archive `E_n` pickup, and claim-lineage deliveries alongside read-only settlement observation (`CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, LC-05, LC-11
/// // Contract: Box<dyn IDeliveryStagePort> composes in BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>, dispatches Send futures from invoke and inspect_settlement, returns Finalized on SagaFinalizer ResumeByKey, and observes Absent read-only without consuming single-use inputs.
/// // Arrange: a BTreeMap holding SettlementDelivery -> Box<dyn IDeliveryStagePort>, Compensable DeliveryStagePortParams, a SagaFinalizer ResumeByKey payload, and a read-only DeliveryStageSettlementQuery.
/// // Act: look up &dyn IDeliveryStagePort, poll invoke and inspect_settlement Send futures to completion.
/// // Assert: dyn IDeliveryStagePort is Send + Sync, invoke resolves to Ok(DeliveryStageOutput::Finalized) for ResaleTransfer, and inspect_settlement resolves to Ok(DeliveryStageSettlementSnapshot::Absent).
/// use std::collections::BTreeMap;
/// use std::num::NonZeroU64;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, OutputSlotCustodyMode,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettledOutputSlot, SettledOutputSlotConstructorParams,
///     SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
///     SettlementOutcomePayload, SettlementOutcomeRecordVersion,
/// };
/// use delivery_stage_port::declaration::{
///     DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclaration,
///     DeliveryStageFinalityDeclarationConstructorParams, DeliveryStageFinalityMode,
///     DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
///     DeliveryStageRefusalCapability, ResaleTransferForm, ResaleTransferFormConstructorParams,
/// };
/// use delivery_stage_port::error::{DeliveryStageError, LiveLeaseConflictErrorParams};
/// use delivery_stage_port::port::{
///     DeliveryStageAbsentStatus, DeliveryStageInvocationEnvelope, DeliveryStageOutput,
///     DeliveryStagePortFuture, DeliveryStagePortParams, DeliveryStagePortPayload,
///     DeliveryStageResumeByKeyRequest, DeliveryStageSagaHookReceipt, DeliveryStageSettlementQuery,
///     DeliveryStageSettlementQueryFuture, DeliveryStageSettlementSnapshot, IDeliveryStagePort,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
///     SuiteChainFormsIdentifier,
/// };
/// use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, PaymentAssetIdFormDescriptor,
///     SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
///
/// struct HookEchoStagePort {
///     now_unix_millis: NonZeroU64,
/// }
///
/// impl IDeliveryStagePort for HookEchoStagePort {
///     fn invoke<'a>(
///         &'a self,
///         params: DeliveryStagePortParams,
///         payload: DeliveryStagePortPayload,
///     ) -> DeliveryStagePortFuture<'a> {
///         Box::pin(async move {
///             match payload.envelope {
///                 DeliveryStageInvocationEnvelope::ResumeByKey(req)
///                     if payload.idempotency_key.execution_scope_kind()
///                         == ExecutionIdempotencyScopeKind::SagaFinalizer =>
///                 {
///                     let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
///                         slot_index: 0,
///                         custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///                         encoded_bytes: b"finalized-resale".to_vec(),
///                     });
///                     let outcome_envelope = slot.and_then(|s| {
///                         SettlementOutcomeEnvelope::try_new(
///                             SettlementOutcomeEnvelopeConstructorParams {
///                                 record_version: params.finality.outcome_record_version(),
///                                 fencing_token: payload
///                                     .fencing_token
///                                     .unwrap_or_else(FencingToken::initial),
///                                 settled_at_unix_millis: self.now_unix_millis.get(),
///                                 payload: SettlementOutcomePayload::OutputProducts {
///                                     slots: vec![s],
///                                 },
///                             },
///                         )
///                     });
///                     match outcome_envelope {
///                         Ok(envelope) => Ok(DeliveryStageOutput::Finalized(Box::new(
///                             DeliveryStageSagaHookReceipt {
///                                 operation_kind: req.operation_kind,
///                                 observed_tier: Some(SettlementTierIdentifier::Hard),
///                                 settled_at_unix_millis: self.now_unix_millis,
///                                 outcome_envelope: envelope,
///                             },
///                         ))),
///                         Err(_) => Err(DeliveryStageError::from_live_lease_conflict(
///                             LiveLeaseConflictErrorParams {
///                                 operation_kind: req.operation_kind,
///                                 unconsumed_inputs: None,
///                             },
///                         )),
///                     }
///                 }
///                 DeliveryStageInvocationEnvelope::Fresh(_)
///                 | DeliveryStageInvocationEnvelope::ResumeByKey(_) => {
///                     Err(DeliveryStageError::from_live_lease_conflict(
///                         LiveLeaseConflictErrorParams {
///                             operation_kind: params.selected_form.operation_kind(),
///                             unconsumed_inputs: None,
///                         },
///                     ))
///                 }
///             }
///         })
///     }
///
///     fn inspect_settlement<'a>(
///         &'a self,
///         _params: DeliveryStagePortParams,
///         payload: DeliveryStageSettlementQuery,
///     ) -> DeliveryStageSettlementQueryFuture<'a> {
///         Box::pin(async move {
///             Ok(DeliveryStageSettlementSnapshot::Absent(
///                 DeliveryStageAbsentStatus {
///                     operation_kind: payload.operation_kind,
///                     observed_at_unix_millis: self.now_unix_millis,
///                 },
///             ))
///         })
///     }
/// }
///
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// // Arrange
/// let now = NonZeroU64::new(1_700_000_002_000).ok_or("nonzero timestamp")?;
/// let mut dispatch: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
///     BTreeMap::new();
/// dispatch.insert(
///     DeliveryStageIdentifier::SettlementDelivery,
///     Box::new(HookEchoStagePort {
///         now_unix_millis: now,
///     }),
/// );
/// let resale_form = ResaleTransferForm::try_new(ResaleTransferFormConstructorParams {
///     statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     minimum_settlement_tier: SettlementTierIdentifier::Hard,
///     is_priced: true,
/// })?;
/// let finality =
///     DeliveryStageFinalityDeclaration::try_new(DeliveryStageFinalityDeclarationConstructorParams {
///         finality_mode: DeliveryStageFinalityMode::Compensable,
///         crash_repetition: DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
///         refusal_capability: DeliveryStageRefusalCapability::MayFollowOwnEffect,
///         declares_idempotent_finalizer: true,
///         declares_idempotent_compensation: true,
///         execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     })?;
/// let params = DeliveryStagePortParams {
///     selected_form: DeliveryStageFormDescriptor::ResaleTransfer(resale_form),
///     release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     expected_verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
///     finality,
///     enforces_delivery_only_ownership_guard: true,
/// };
/// let idempotency_key =
///     ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: now.get(),
///     })?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let payload = DeliveryStagePortPayload {
///     idempotency_key,
///     fencing_token: Some(FencingToken::initial()),
///     input_fingerprint: None,
///     envelope: DeliveryStageInvocationEnvelope::ResumeByKey(DeliveryStageResumeByKeyRequest {
///         operation_kind: DeliveryStageOperationKind::ResaleTransfer,
///         deployment_id: deployment_id.clone(),
///         entitlement_id: None,
///         target_interval: None,
///     }),
/// };
/// let query = DeliveryStageSettlementQuery {
///     idempotency_key,
///     input_fingerprint: None,
///     operation_kind: DeliveryStageOperationKind::ResaleTransfer,
///     deployment_id,
///     entitlement_id: None,
///     target_interval: None,
///     parameter_set_digest: None,
/// };
///
/// // Act
/// let port: &dyn IDeliveryStagePort = dispatch
///     .get(&DeliveryStageIdentifier::SettlementDelivery)
///     .map(Box::as_ref)
///     .ok_or("member absent")?;
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut invoke_fut = port.invoke(params, payload);
/// let invoke_out = match invoke_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("invoke future pending".into()),
/// };
/// let mut query_fut = port.inspect_settlement(params, query);
/// let query_out = match query_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("query future pending".into()),
/// };
///
/// // Assert
/// assert_send_sync::<dyn IDeliveryStagePort>();
/// assert!(matches!(
///     invoke_out,
///     DeliveryStageOutput::Finalized(ref receipt)
///         if receipt.operation_kind == DeliveryStageOperationKind::ResaleTransfer
/// ));
/// assert_eq!(
///     query_out,
///     DeliveryStageSettlementSnapshot::Absent(DeliveryStageAbsentStatus {
///         operation_kind: DeliveryStageOperationKind::ResaleTransfer,
///         observed_at_unix_millis: now,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IDeliveryStagePort: Send + Sync {
    /// Executes a fresh write-path delivery (`Mint`, `ResaleTransfer`, `AssetScopeGrant`, `ArchiveEnvelopePickup`, `ClaimLineage`) or key-only resume, finalization, or compensation (`CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
    fn invoke<'a>(
        &'a self,
        params: DeliveryStagePortParams,
        payload: DeliveryStagePortPayload,
    ) -> DeliveryStagePortFuture<'a>;

    /// Observes external chain and custody settlement state read-only (`Settled`, `Pending`, `Absent`, or data-only `ObservedRefusal`) for lapsed-lease reconciliation without mutating state or consuming single-use inputs (`CD-01` to `CD-06`, `LC-05`, `LC-11`).
    fn inspect_settlement<'a>(
        &'a self,
        params: DeliveryStagePortParams,
        payload: DeliveryStageSettlementQuery,
    ) -> DeliveryStageSettlementQueryFuture<'a>;
}
