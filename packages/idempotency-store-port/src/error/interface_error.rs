//! Opaque member-source aliases, move-only constructor-rejection and single-use recovery bundles, structured instrumentation view, and [`IdempotencyStoreError`] for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapper,
};
use protocol_products::credential_forms::{IssuanceSecretFormDescriptor, IssuanceSecretProduct};
use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, SingleUseDeploymentId};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, SignedIntentFormDescriptor,
    SignedIntentProduct,
};

use crate::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    ObservedSettlementOutcomeRecord, SingleUseCustodySlot, SingleUseCustodySlotForm,
};

use super::interface_contexts::{
    DeduplicationConflictProjection, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreRefusalDetail, ReceiptFormRefusalContext,
};
use super::interface_identifiers::{
    IdempotencyStoreCauseKind, IdempotencyStoreDisposition, IdempotencyStoreErrorBuildReason,
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreRefusalKind, IdempotencyStoreSlotKind,
};

/// Uniquely owned thread-safe opaque adapter or concrete member error handle (`zero Arc/Rc`).
pub type BoxedMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Shared reference to an erased `std::error::Error + 'static` cause for [`std::error::Error::source`].
pub type DynErrorSourceRef<'a> = &'a (dyn std::error::Error + 'static);

/// Shared reference to a thread-safe `std::error::Error + Send + Sync + 'static` opaque member error.
pub type DynSendSyncErrorRef<'a> = &'a (dyn std::error::Error + Send + Sync + 'static);

/// Move-only constructor parameters for [`IdempotencyStoreErrorRejectedError::from_parts`].
pub struct IdempotencyStoreErrorRejectedParams {
    /// Secret-free validation failure explaining why [`IdempotencyStoreError::try_new`] rejected construction.
    pub reason: IdempotencyStoreErrorBuildReason,
    /// Unconsumed move-only single-use custody slots preserved intact on rejected construction.
    pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Move-only constructor-rejection error returned by [`IdempotencyStoreError::try_new`] preserving unconsumed single-use custody slots.
pub struct IdempotencyStoreErrorRejectedError {
    pub(super) reason: IdempotencyStoreErrorBuildReason,
    pub(super) unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Closed family-level cause pairing either a uniquely owned opaque member error or a protocol-level [`IdempotencyStoreRefusalDetail`].
pub enum IdempotencyStoreCause {
    /// Adapter or concrete member error carried unchanged behind [`BoxedMemberError`].
    MemberSource(BoxedMemberError),
    /// Structured protocol-level family refusal detail.
    RefusalDetail(IdempotencyStoreRefusalDetail),
}

/// Form-descriptor-only summary of an unconsumed [`SingleUseCustodySlot`] exposing zero raw secret or payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoveredSingleUseSlotSummary {
    /// Zero-based canonical input custody slot index.
    pub slot_index: u16,
    /// Closed custody slot form descriptor.
    pub slot_form: SingleUseCustodySlotForm,
    /// Projected single-use consumption scope.
    pub single_use_scope: SingleUseScope,
    /// Projected secret material kind (`Some` on secret `RawWrapper` and `IssuanceSecret`, `None` on public forms).
    pub secret_material_kind: Option<SecretMaterialKind>,
    /// Projected secret custody persistence class (`Some` whenever `secret_material_kind` is `Some`).
    pub secret_custody_class: Option<SecretCustodyClass>,
    /// Projected `SecretFormDescriptor` when `slot_form` is a secret-backed `RawWrapper`, or `None` otherwise.
    pub raw_secret_form: Option<SecretFormDescriptor>,
    /// Whether durable persistence of this slot requires authenticated at-rest encryption.
    pub requires_at_rest_encryption: bool,
}

/// Indexed move-only raw [`SingleUseWrapper`] slot extracted on pre-custody recovery.
pub struct RecoveredRawWrapperSlot {
    /// Zero-based canonical input custody slot index.
    pub slot_index: u16,
    /// Closed single-use wrapper form descriptor.
    pub slot_form: SingleUseFormDescriptor,
    /// Recovered unconsumed move-only [`SingleUseWrapper`].
    pub wrapper: SingleUseWrapper,
}

/// Indexed move-only [`SingleUseDeploymentId`] slot extracted on pre-custody recovery.
pub struct RecoveredDeploymentAllocationSlot {
    /// Zero-based canonical input custody slot index.
    pub slot_index: u16,
    /// Closed deployment identifier form descriptor.
    pub slot_form: DeploymentIdFormDescriptor,
    /// Recovered unconsumed move-only [`SingleUseDeploymentId`].
    pub product: SingleUseDeploymentId,
}

/// Indexed move-only [`IssuanceSecretProduct`] slot extracted on pre-custody recovery.
pub struct RecoveredIssuanceSecretSlot {
    /// Zero-based canonical input custody slot index.
    pub slot_index: u16,
    /// Closed credential issuance-secret form descriptor.
    pub slot_form: IssuanceSecretFormDescriptor,
    /// Recovered unconsumed move-only [`IssuanceSecretProduct`].
    pub product: IssuanceSecretProduct,
}

/// Indexed move-only [`SignedIntentProduct`] slot extracted on pre-custody recovery.
pub struct RecoveredSignedIntentSlot {
    /// Zero-based canonical input custody slot index.
    pub slot_index: u16,
    /// Closed signed-intent form descriptor.
    pub slot_form: SignedIntentFormDescriptor,
    /// Recovered unconsumed move-only [`SignedIntentProduct`].
    pub product: SignedIntentProduct,
}

/// Indexed move-only [`ClaimVoucherProduct`] slot extracted on pre-custody recovery.
pub struct RecoveredClaimVoucherSlot {
    /// Zero-based canonical input custody slot index.
    pub slot_index: u16,
    /// Closed claim-voucher form descriptor.
    pub slot_form: ClaimVoucherFormDescriptor,
    /// Recovered unconsumed move-only [`ClaimVoucherProduct`].
    pub product: ClaimVoucherProduct,
}

/// Partitioned move-only bundle of unconsumed single-use inputs preserving encounter order per partition.
pub struct RecoveredSingleUseInputs {
    /// Recovered raw [`SingleUseWrapper`] slots in encounter order.
    pub raw_wrappers: Vec<RecoveredRawWrapperSlot>,
    /// Recovered [`SingleUseDeploymentId`] allocation slots in encounter order.
    pub deployment_allocations: Vec<RecoveredDeploymentAllocationSlot>,
    /// Recovered [`IssuanceSecretProduct`] slots in encounter order.
    pub issuance_secrets: Vec<RecoveredIssuanceSecretSlot>,
    /// Recovered [`SignedIntentProduct`] slots in encounter order.
    pub signed_intents: Vec<RecoveredSignedIntentSlot>,
    /// Recovered [`ClaimVoucherProduct`] slots in encounter order.
    pub claim_vouchers: Vec<RecoveredClaimVoucherSlot>,
}

/// Secret-free structured telemetry projection emitted by [`IdempotencyStoreError::instrumentation_summary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdempotencyStoreErrorInstrumentationView {
    /// Concrete-independent failure disposition.
    pub disposition: IdempotencyStoreDisposition,
    /// Store operation kind on which the error occurred.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Optional selected or target store member identifier.
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Closed cause classification (`MemberSource` or `RefusalDetail`).
    pub cause_kind: IdempotencyStoreCauseKind,
    /// Closed refusal classification when `cause_kind == RefusalDetail`.
    pub refusal_kind: Option<IdempotencyStoreRefusalKind>,
    /// Rejected store slot when `refusal_kind == Some(ReceiptFormRefusal)`.
    pub rejected_slot: Option<IdempotencyStoreSlotKind>,
    /// Replayed observed outside-service settlement fact kind when `refusal_kind == Some(ReplayedFailure)`.
    pub replayed_fact_kind: Option<ObservedSettlementFactKind>,
    /// Form-descriptor-only recorded-vs-presented deduplication summary when `refusal_kind == Some(KeyPayloadMismatch)`.
    pub deduplication_conflict: Option<DeduplicationConflictProjection>,
    /// Form-descriptor-only unconsumed single-use slot summaries in encounter order.
    pub unconsumed_slots: Vec<RecoveredSingleUseSlotSummary>,
}

/// Fallible constructor parameters for [`IdempotencyStoreError::try_new`].
pub struct IdempotencyStoreErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: IdempotencyStoreDisposition,
    /// Store operation kind on which the error occurred.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Optional store member identifier (`None` prior to member selection).
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Closed cause carrying either a [`BoxedMemberError`] or [`IdempotencyStoreRefusalDetail`].
    pub cause: IdempotencyStoreCause,
    /// Unconsumed move-only single-use custody slots returned to the caller on pre-custody outcomes.
    pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Infallible constructor parameters for [`IdempotencyStoreError::from_pre_custody_member`].
pub struct PreCustodyMemberErrorParams {
    /// Pre-custody disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: IdempotencyStorePreCustodyDisposition,
    /// Store operation kind on which the member failed prior to taking durable custody.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Optional store member identifier.
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Uniquely owned thread-safe opaque member error.
    pub source: BoxedMemberError,
    /// Unconsumed move-only single-use custody slots preserved in encounter order.
    pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Infallible constructor parameters for [`IdempotencyStoreError::from_pre_custody_receipt_refusal`].
pub struct PreCustodyReceiptRefusalErrorParams {
    /// Pre-custody disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: IdempotencyStorePreCustodyDisposition,
    /// Optional store member identifier.
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Validated receipt/form refusal context supplying `operation_kind`.
    pub receipt_refusal: ReceiptFormRefusalContext,
    /// Unconsumed move-only single-use custody slots preserved in encounter order.
    pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Infallible constructor parameters for [`IdempotencyStoreError::from_pre_custody_refusal`].
pub struct PreCustodyRefusalErrorParams {
    /// Pre-custody disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: IdempotencyStorePreCustodyDisposition,
    /// Store operation kind raising the protocol refusal.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Optional store member identifier.
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Closed pre-custody non-receipt, non-replay refusal detail.
    pub refusal: IdempotencyStorePreCustodyRefusal,
    /// Unconsumed move-only single-use custody slots preserved in encounter order.
    pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Infallible zero-slot constructor parameters for [`IdempotencyStoreError::from_replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedFailureErrorParams {
    /// Pre-custody disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: IdempotencyStorePreCustodyDisposition,
    /// Store operation kind replaying the settled observed-settlement record.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Optional store member identifier.
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Narrowed data-only observed outside-service settlement record.
    pub observed_outcome: ObservedSettlementOutcomeRecord,
}

/// Infallible zero-slot constructor parameters for [`IdempotencyStoreError::from_post_custody_member`].
pub struct PostCustodyMemberErrorParams {
    /// Post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
    pub disposition: IdempotencyStorePostCustodyDisposition,
    /// Store operation kind failing after durable custody or settlement.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Optional store member identifier.
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Uniquely owned thread-safe opaque member error.
    pub source: BoxedMemberError,
}

/// Infallible zero-slot constructor parameters for [`IdempotencyStoreError::from_post_custody_emitted_output_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostCustodyEmittedOutputRefusalParams {
    /// Post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
    pub disposition: IdempotencyStorePostCustodyDisposition,
    /// Store operation kind whose emitted output violated its declared output form.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Optional store member identifier.
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional upstream [`IdempotencyStoreDeclarationError`] describing the emitted output discrepancy.
    pub declaration_error: Option<IdempotencyStoreDeclarationError>,
}

/// Concrete-independent, uniquely owned, thread-safe family error for `idempotency-store-port` with pre-custody move recovery of unconsumed single-use inputs.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-ERROR-TOTAL-PRE-CUSTODY-CONSTRUCTORS, BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-HIT, BRANCH-ERROR-CONSUME-AND-SPLIT-SINGLE-USE-INPUTS, BRANCH-ERROR-INSPECT-AND-INSTRUMENTATION-SUMMARY
/// // Contract: IdempotencyStoreError::from_pre_custody_member preserves unconsumed single-use custody slots in encounter order and split_unconsumed_single_use_inputs moves them out while keeping the opaque member error recoverable by reference.
/// // Arrange: one CustodyProtected SingleUseCustodySlot and a custom thread-safe std::error::Error member error.
/// // Act: construct via from_pre_custody_member, inspect instrumentation_summary, and split via split_unconsumed_single_use_inputs.
/// // Assert: instrumentation_summary reports 1 unconsumed slot without exposing secret bytes, recovered_inputs holds 1 raw_wrapper slot, and error_without_inputs downcasts the member error intact.
/// use std::fmt::{Display, Formatter};
///
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use idempotency_store_port::declaration::{
///     IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, SingleUseCustodySlot,
///     SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
/// };
/// use idempotency_store_port::error::{
///     IdempotencyStoreCauseKind, IdempotencyStoreDisposition, IdempotencyStoreError,
///     IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct AdapterIoFailure(&'static str);
/// impl Display for AdapterIoFailure {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "{}", self.0)
///     }
/// }
/// impl std::error::Error for AdapterIoFailure {}
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::IdentitySigningKey { declared_byte_length: 4 };
/// let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: su_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0xA1, 0xB2, 0xC3, 0xD4],
///         },
///     )?),
/// })?;
/// let slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
///     slot_index: 3,
///     slot_form: SingleUseCustodySlotForm::RawWrapper(su_form),
///     value: SingleUseCustodyValue::RawWrapper(wrapper),
/// })
/// .map_err(|err| err.reason().clone())?;
///
/// // Act
/// let error = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
///     disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
///     operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
///     member_identifier: Some(IdempotencyStoreIdentifier::Redb),
///     source: Box::new(AdapterIoFailure("btree-page-full")),
///     unconsumed_single_use_slots: vec![slot],
/// });
/// let summary = error.instrumentation_summary();
/// let split = error.split_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(summary.disposition, IdempotencyStoreDisposition::PreEffectFailure);
/// assert_eq!(summary.cause_kind, IdempotencyStoreCauseKind::MemberSource);
/// assert_eq!(summary.unconsumed_slots.len(), 1);
/// assert_eq!(split.recovered_inputs.total_slot_count(), 1);
/// assert_eq!(split.recovered_inputs.raw_wrappers[0].slot_index, 3);
/// assert!(!split.error_without_inputs.has_unconsumed_single_use_inputs());
/// assert_eq!(
///     split.error_without_inputs.downcast_member_source::<AdapterIoFailure>(),
///     Some(&AdapterIoFailure("btree-page-full"))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct IdempotencyStoreError {
    pub(super) disposition: IdempotencyStoreDisposition,
    pub(super) operation_kind: IdempotencyStoreOperationKind,
    pub(super) member_identifier: Option<IdempotencyStoreIdentifier>,
    pub(super) cause: IdempotencyStoreCause,
    pub(super) unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Move-only split outcome produced by [`IdempotencyStoreError::split_unconsumed_single_use_inputs`].
pub struct IdempotencyStoreErrorSplit {
    /// Original [`IdempotencyStoreError`] retaining its disposition, operation, member, and opaque `BoxedMemberError` with empty `unconsumed_single_use_slots`.
    pub error_without_inputs: IdempotencyStoreError,
    /// Partitioned move-only unconsumed single-use inputs extracted in encounter order.
    pub recovered_inputs: RecoveredSingleUseInputs,
}
