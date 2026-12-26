//! Boxed error-context records, fenced keystore error wrapper, and `< 128`-byte [`CredentialStoreReconcileError`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, ObservedSettlementOutcome,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::deployment_identity::PrincipalId;

use crate::acceptance::CredentialStoreCompositionRefusal;
use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeySlotId,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};
use crate::error::CredentialStoreError;
use crate::port::CredentialStoreSlotObservation;

use super::interface_identifiers::{
    CredentialStoreCustodiedSlotViolation, CredentialStoreEmittedOutputViolation,
    CredentialStoreObservedConflictReason,
};

/// Borrowed `'static` standard error reference used when erasing concrete source references in [`std::error::Error::source`].
pub(super) type ErasedErrorSourceRef<'a> = &'a (dyn std::error::Error + 'static);

/// Secret-free diagnostic context for a settled replay record incompatible with member capabilities or expected output forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IncompatibleSettledOutcomeContext {
    /// Retained [`SettlementOutcomeRecordVersion`] reported on the incompatible settled record.
    pub record_version: SettlementOutcomeRecordVersion,
    /// Settled [`FencingToken`] reported on the incompatible settled record.
    pub settled_fencing_token: FencingToken,
}

/// Secret-free diagnostic context for a `CredentialStoreSlotInspection` whose identity or fencing fields disagreed with the request.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotInspectionMismatchContext {
    /// Expected operating-system keystore member identifier.
    pub expected_identifier: CredentialStoreIdentifier,
    /// Actual member identifier returned by `inspect_slot`.
    pub actual_identifier: CredentialStoreIdentifier,
    /// Expected authorized holder principal.
    pub expected_holder_principal: PrincipalId,
    /// Actual holder principal returned by `inspect_slot`.
    pub actual_holder_principal: PrincipalId,
    /// Expected primary target wrapping-key slot identifier.
    pub expected_target_slot_id: WrappingKeySlotId,
    /// Actual target wrapping-key slot identifier returned by `inspect_slot`.
    pub actual_target_slot_id: WrappingKeySlotId,
    /// Expected active reclaimed fencing token.
    pub expected_fencing_token: FencingToken,
    /// Actual fencing token returned by `inspect_slot`.
    pub actual_fencing_token: FencingToken,
}

/// Secret-free diagnostic context for an occupied keystore slot carrying a fencing token strictly greater than the reclaimed grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservedSlotFencingConflictContext {
    /// Planned irreversible operation encountering the higher-fenced slot.
    pub operation_kind: CredentialStoreOperationKind,
    /// Inspected primary target wrapping-key slot identifier.
    pub target_slot_id: WrappingKeySlotId,
    /// Reclaimed active fencing token presented by reconciliation.
    pub active_fencing_token: FencingToken,
    /// Higher recorded fencing token observed on the occupied keystore slot.
    pub observed_fencing_token: FencingToken,
    /// Lifecycle state recorded on the higher-fenced keystore slot.
    pub observed_lifecycle_state: WrappingKeySlotLifecycleState,
}

/// Secret-free diagnostic context for a non-secret observed keystore conflict durably settled under `ObservedServiceSettlement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledObservedConflictContext {
    /// Structured reason explaining why the observed slot contradicted the planned operation.
    pub conflict_reason: CredentialStoreObservedConflictReason,
    /// Inspected primary target wrapping-key slot identifier.
    pub target_slot_id: WrappingKeySlotId,
    /// Non-secret slot observation returned by `inspect_slot`.
    pub observation: CredentialStoreSlotObservation,
    /// Data-only settled [`ObservedSettlementOutcome`] persisted without error objects or raw secrets.
    pub observed_outcome: ObservedSettlementOutcome,
    /// Active reclaimed [`FencingToken`] under which the observed conflict settled.
    pub settled_fencing_token: FencingToken,
    /// Durable retention expiry deadline in Unix milliseconds reported by the idempotency store.
    pub retention_expires_at_unix_millis: u64,
}

/// Secret-free diagnostic context for a reclaimed single-use custody slot that failed pre-invoke conformance checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodiedWrapperConformanceContext {
    /// Planned key-consuming irreversible operation (`StoreWrappingKey` or `RotateWrappingKey`).
    pub operation_kind: CredentialStoreOperationKind,
    /// Expected symmetric wrapping-key width class from the stage plan.
    pub expected_width: WrappingKeyWidthClass,
    /// Closed conformance violation detected on the reclaimed custody slot.
    pub violation: CredentialStoreCustodiedSlotViolation,
}

/// Secret-free diagnostic context for an emitted [`crate::port::CredentialStoreOutput`] that failed post-invoke verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmittedOutputVerificationContext {
    /// Planned irreversible operation whose emitted output failed verification.
    pub operation_kind: CredentialStoreOperationKind,
    /// Active reclaimed [`FencingToken`] governing the failed verification.
    pub active_fencing_token: FencingToken,
    /// Closed verification violation detected on the emitted output.
    pub violation: CredentialStoreEmittedOutputViolation,
}

/// Move-only constructor parameters for [`FencedCredentialStoreError::new`].
pub struct FencedCredentialStoreErrorParams {
    /// Underlying concrete-independent [`CredentialStoreError`] returned by `ICredentialStorePort`.
    pub error: CredentialStoreError,
    /// Requested release permission, clamped to `false` unless `error.disposition() == CredentialStoreDisposition::ValueRefusal`.
    pub unconsumed_inputs_releasable: bool,
}

/// Move-only wrapper gating by-move extraction of unconsumed single-use inputs on whether durable store custody was settled (`IW-04`, `CR-07`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-ERROR-UNCONSUMED-INPUTS-RECOVERY
/// // Contract: FencedCredentialStoreError::new clamps unconsumed_inputs_releasable to false on PreEffectFailure so unsettled single-use custody cannot be duplicated in memory.
/// // Arrange: a PreEffectFailure CredentialStoreError carrying an unconsumed single-use wrapping key and unconsumed_inputs_releasable = true.
/// // Act: construct FencedCredentialStoreError::new, inspect unconsumed_inputs_releasable() and has_releasable_unconsumed_inputs(), and consume via into_releasable_unconsumed_inputs().
/// // Assert: releasable flag is clamped to false, has_releasable_unconsumed_inputs() is false, and into_releasable_unconsumed_inputs() returns an empty bundle.
/// use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreOperationKind, WrappingKeyWidthClass,
/// };
/// use credential_store_port::error::{
///     CredentialStoreError, CredentialStoreUnconsumedInputs,
///     PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
///     PreEffectRefusalErrorParams,
/// };
/// use credential_store_port::reconcile::{
///     FencedCredentialStoreError, FencedCredentialStoreErrorParams,
/// };
///
/// // Arrange
/// let key = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
///         secret_bytes: b"DOCTEST_FENCED_UNSETTLED_KEY_001".to_vec(),
///     })?),
/// })?;
/// let inner = CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
///     disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
///     operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
///     detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
///     unconsumed_inputs: CredentialStoreUnconsumedInputs {
///         single_use_wrapping_key: Some(key),
///         secret_material: None,
///     },
/// });
///
/// // Act
/// let fenced = FencedCredentialStoreError::new(FencedCredentialStoreErrorParams {
///     error: inner,
///     unconsumed_inputs_releasable: true,
/// });
/// let releasable = fenced.unconsumed_inputs_releasable();
/// let has_releasable = fenced.has_releasable_unconsumed_inputs();
/// let recovered = fenced.into_releasable_unconsumed_inputs();
///
/// // Assert
/// assert!(!releasable);
/// assert!(!has_releasable);
/// assert!(recovered.is_empty());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FencedCredentialStoreError {
    pub(super) error: CredentialStoreError,
    pub(super) unconsumed_inputs_releasable: bool,
}

/// Uniquely owned thread-safe error returned by [`super::reconcile_credential_store`] with `std::mem::size_of::<Self>() < MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES` (`128`) (`XA-03`, `IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-ERROR-SIZE-UNDER-128-BYTES, BRANCH-ERROR-RECOVERY-CLASSIFICATION-MAPPING
/// // Contract: CredentialStoreReconcileError and CredentialStoreReconcileOutcomeValidationError stay strictly below 128 bytes and map pre-flight errors to InspectCallerPreconditions.
/// // Arrange: CredentialStoreReconcileError::ZeroCallStartTimestamp and std::mem::size_of checks for both error enums.
/// // Act: read both byte sizes and query recovery_classification(), requires_operator_escalation(), and is_durably_settled_failure().
/// // Assert: both sizes are strictly less than MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES and ZeroCallStartTimestamp classifies as InspectCallerPreconditions with (false, false).
/// use credential_store_port::reconcile::{
///     CredentialStoreReconcileError, CredentialStoreReconcileOutcomeValidationError,
///     CredentialStoreReconcileRecoveryClassification,
///     MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES,
/// };
///
/// // Arrange
/// let err = CredentialStoreReconcileError::ZeroCallStartTimestamp;
///
/// // Act
/// let reconcile_bytes = std::mem::size_of::<CredentialStoreReconcileError>();
/// let validation_bytes = std::mem::size_of::<CredentialStoreReconcileOutcomeValidationError>();
/// let classification = err.recovery_classification();
///
/// // Assert
/// assert!(reconcile_bytes < MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES);
/// assert!(validation_bytes < MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES);
/// assert_eq!(
///     classification,
///     CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions
/// );
/// assert!(!err.requires_operator_escalation());
/// assert!(!err.is_durably_settled_failure());
/// ```
pub enum CredentialStoreReconcileError {
    /// Caller supplied a zero `call_started_at_unix_millis` below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroCallStartTimestamp,
    /// Caller supplied a `call_started_at_unix_millis` strictly earlier than `stage_key.issued_at_unix_millis()`.
    CallStartPrecedesStageKeyIssue {
        /// Issue timestamp recorded on `payload.stage_key`.
        stage_key_issued_at_unix_millis: u64,
        /// Non-causal earlier start timestamp supplied by the caller.
        call_started_at_unix_millis: u64,
    },
    /// Reconciliation was requested for non-irreversible `LoadWrappingKey`.
    NonIrreversibleOperation {
        /// Non-irreversible credential-store operation kind refused from reconciliation.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Stage key's execution scope disagreed with `params.stage_plan_params.execution_scope()`.
    StageKeyScopeMismatch {
        /// Expected execution scope declared on `params.stage_plan_params`.
        expected_scope: ExecutionIdempotencyScopeKind,
        /// Actual execution scope carried by `payload.stage_key`.
        actual_scope: ExecutionIdempotencyScopeKind,
    },
    /// Selected [`CredentialStoreIdentifier`] was absent from `deps.credential_store_members`.
    UnselectedCredentialStoreMember {
        /// Requested keystore member identifier missing from the collaborator map.
        identifier: CredentialStoreIdentifier,
    },
    /// Collaborator map entry's `CredentialStoreDeclaration::identifier()` disagreed with its map key.
    RegisteredMemberIdentifierMismatch {
        /// Requested keystore member identifier key.
        requested_identifier: CredentialStoreIdentifier,
        /// Conflicting identifier declared on the registered member.
        declared_identifier: CredentialStoreIdentifier,
    },
    /// Requested `SettlementOutcomeRecordVersion` was absent from `member.declaration.supported_outcome_record_versions()`.
    UnsupportedOutcomeRecordVersion {
        /// Selected keystore member identifier rejecting `record_version`.
        identifier: CredentialStoreIdentifier,
        /// Unsupported settlement outcome record version.
        record_version: SettlementOutcomeRecordVersion,
    },
    /// Pre-flight `accept_credential_store` refused the stage plan and member declaration.
    Acceptance(Box<CredentialStoreCompositionRefusal>),
    /// Upstream `call_idempotency_store` returned an [`IdempotencyStoreError`] preserved verbatim.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// `call_idempotency_store` returned an `IdempotencyStoreOutput` arm disagreeing with the invoked store operation.
    UnexpectedIdempotencyStoreOutput {
        /// Store operation kind invoked by reconciliation.
        expected_operation: IdempotencyStoreOperationKind,
        /// Conflicting store operation kind projected from the received output envelope.
        received_operation: IdempotencyStoreOperationKind,
    },
    /// Settled replay record disagreed with member supported versions or expected `PublicMultiUse` receipt schema.
    IncompatibleSettledOutcomeRecord(Box<IncompatibleSettledOutcomeContext>),
    /// Constructing `IdempotencyOutcomeRecord` or its data-only settlement primitives failed validation.
    OutcomeRecordAssembly(Box<IdempotencyStoreDeclarationError>),
    /// Keystore `inspect_slot` or `invoke` returned a [`CredentialStoreError`] fenced behind [`FencedCredentialStoreError`].
    CredentialStore(Box<FencedCredentialStoreError>),
    /// `inspect_slot` returned metadata disagreeing with member, holder principal, target slot, or active fencing token.
    SlotInspectionIdentityMismatch(Box<SlotInspectionMismatchContext>),
    /// Occupied keystore slot carried a recorded fencing token strictly higher than the reclaimed active grant.
    ObservedSlotFencingConflict(Box<ObservedSlotFencingConflictContext>),
    /// Observed keystore state contradicted the planned operation and was durably settled under `ObservedServiceSettlement`.
    SettledObservedConflict(Box<SettledObservedConflictContext>),
    /// Reclaimed `in_flight_custody_slots` length disagreed with the operation's expected single-use custody cardinality.
    InvalidCustodiedInputs {
        /// Planned irreversible operation checking custody cardinality.
        operation_kind: CredentialStoreOperationKind,
        /// Expected custody slot count (`1` for key-consuming writes, `0` otherwise).
        expected_slots: usize,
        /// Actual reclaimed custody slot count.
        actual_slots: usize,
    },
    /// Reclaimed single-use custody slot failed index, variant, receipt-inspection, or custody-exposure conformance.
    CustodiedWrapperConformance(Box<CustodiedWrapperConformanceContext>),
    /// Re-executed keystore `CredentialStoreOutput` failed slot-form or receipt-attribution verification.
    EmittedOutputVerification(Box<EmittedOutputVerificationContext>),
}
