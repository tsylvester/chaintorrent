//! Closed failure cause, typed failure cause selector, validation reason, move-only rejection and recovery split, telemetry view, and [`RedbIdempotencyStoreError`] types for [`super`].

use at_rest_cipher_port::error::{AtRestCipherDisposition, AtRestCipherError};
use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, IdempotencyScopeKind};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use clock_port::error::{ClockDisposition, ClockError};
use filesystem_port::error::{FilesystemDisposition, FilesystemError};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, SingleUseCustodySlot,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, RecoveredSingleUseSlotSummary,
};

use crate::declaration::{RedbDeclarationError, RedbInnerFamilyKind};

use super::interface::{
    RedbErrorCauseKind, RedbErrorDomain, RedbOperationErrorContext, RedbStorageFailureDetail,
    RedbStorageFailureKind,
};

/// Closed uniquely owned failure cause confining `redb` storage failures and preserving unchanged inner family and validation errors (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Debug, PartialEq, Eq)]
pub enum RedbIdempotencyStoreCause {
    /// Confined vendor `redb` database, table, transaction, storage, commit, framing, deadline, or custody-invariant failure.
    Storage(RedbStorageFailureDetail),
    /// Unchanged inner `clock-port` family error.
    Clock(Box<ClockError>),
    /// Unchanged inner `filesystem-port` family error.
    Filesystem(Box<FilesystemError>),
    /// Unchanged inner `at-rest-cipher-port` family error.
    AtRestCipher(Box<AtRestCipherError>),
    /// Unchanged adapter declaration or custody-slot eligibility refusal from [`crate::declaration`].
    Declaration(Box<RedbDeclarationError>),
    /// Unchanged `idempotency-store-port` declaration or record-validation refusal.
    PortDeclaration(Box<IdempotencyStoreDeclarationError>),
    /// Unchanged idempotency-primitive validation error.
    Primitive(IdempotencyPrimitiveError),
    /// Unchanged single-use boundary wrapper error.
    SingleUseWrapper(SingleUseWrapperError),
    /// Unchanged secret boundary wrapper error.
    SecretWrapper(SecretWrapperError),
}

/// Infallible typed failure cause binding `Storage` table attribution directly to the enclosing [`RedbOperationErrorContext::table_kind`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Debug, PartialEq, Eq)]
pub enum RedbTypedFailureCause {
    /// Confined `redb` storage failure whose table binds to `operation_context.table_kind()` when `use_context_table` is `true` and `None` otherwise.
    Storage {
        /// Closed confined storage-failure category.
        failure_kind: RedbStorageFailureKind,
        /// When `true`, attaches `operation_context.table_kind()`; when `false`, records `None`.
        use_context_table: bool,
    },
    /// Unchanged inner `clock-port` family error.
    Clock(Box<ClockError>),
    /// Unchanged inner `filesystem-port` family error.
    Filesystem(Box<FilesystemError>),
    /// Unchanged inner `at-rest-cipher-port` family error.
    AtRestCipher(Box<AtRestCipherError>),
    /// Unchanged adapter declaration or custody-slot eligibility refusal from [`crate::declaration`].
    Declaration(Box<RedbDeclarationError>),
    /// Unchanged `idempotency-store-port` declaration or record-validation refusal.
    PortDeclaration(Box<IdempotencyStoreDeclarationError>),
    /// Unchanged idempotency-primitive validation error.
    Primitive(IdempotencyPrimitiveError),
    /// Unchanged single-use boundary wrapper error.
    SingleUseWrapper(SingleUseWrapperError),
    /// Unchanged secret boundary wrapper error.
    SecretWrapper(SecretWrapperError),
}

/// Secret-free, uniquely owned validation error returned by [`super`] identifier admissions, [`RedbOperationErrorContext::try_new`], and [`RedbIdempotencyStoreError::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedbErrorBuildReason {
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Closed error-identifier domain rejecting `unrecognized_name`.
        domain: RedbErrorDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Fixed-table operation context supplied a `table_kind` disagreeing with `operation_kind.fixed_table_kind()`.
    OperationTableMismatch {
        /// Fixed-table store operation kind.
        operation_kind: IdempotencyStoreOperationKind,
        /// Expected fixed durable table for `operation_kind`.
        expected_table: IdempotencyRecordTableKind,
        /// Rejected `table_kind` supplied by caller.
        actual_table: Option<IdempotencyRecordTableKind>,
    },
    /// Table-scan operation (`ListLapsedRecords` or `PurgeExpiredRecords`) received a `stage_key` or `fencing_token`.
    ScanOperationForbidsKeyOrToken {
        /// Table-scan operation rejecting key or fencing-token attachment.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// Operation context supplied a `fencing_token` without a `stage_key`.
    FencingTokenWithoutStageKey,
    /// Operation context supplied a `stage_key` without a confining holder `namespace`.
    StageKeyWithoutNamespace,
    /// Operation context paired a `stage_key` whose `scope_kind` is not admitted by `table_kind`.
    ScopeNotAdmittedByTable {
        /// Target durable record table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Rejected key execution scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) received non-empty `unconsumed_single_use_slots`.
    SingleUseRecoveryForbiddenForDisposition {
        /// Post-custody disposition forbidding single-use input recovery.
        disposition: IdempotencyStoreDisposition,
        /// Rejected non-zero unconsumed single-use slot count.
        slot_count: usize,
    },
    /// Storage failure detail attributed a `failure_table` disagreeing with `operation_context.table_kind()`.
    StorageTableContextMismatch {
        /// Table bound on the enclosing [`RedbOperationErrorContext`].
        context_table: Option<IdempotencyRecordTableKind>,
        /// Conflicting table recorded on [`RedbStorageFailureDetail`].
        failure_table: IdempotencyRecordTableKind,
    },
}

/// Move-only constructor parameters for [`RedbIdempotencyStoreErrorRejectedError::from_parts`].
pub struct RedbIdempotencyStoreErrorRejectedParams {
    /// Secret-free validation failure explaining why [`RedbIdempotencyStoreError::try_new`] rejected construction.
    pub reason: RedbErrorBuildReason,
    /// Unconsumed move-only single-use custody slots preserved intact on rejected construction (`CR-07`).
    pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Move-only constructor-rejection error returned by [`RedbIdempotencyStoreError::try_new`] preserving unconsumed single-use custody slots (`CR-07`).
pub struct RedbIdempotencyStoreErrorRejectedError {
    pub(super) reason: RedbErrorBuildReason,
    pub(super) unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Secret-free structured telemetry projection emitted by [`RedbIdempotencyStoreError::instrumentation_view`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbErrorInstrumentationView {
    /// Concrete store member identifier (always [`IdempotencyStoreIdentifier::Redb`]).
    pub member_identifier: IdempotencyStoreIdentifier,
    /// Concrete-independent failure disposition.
    pub disposition: IdempotencyStoreDisposition,
    /// Store operation kind on which the failure occurred.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Optional durable record table kind.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Closed cause classification.
    pub cause_kind: RedbErrorCauseKind,
    /// Optional inner family classification (`Some` for `Clock`, `Filesystem`, or `AtRestCipher`).
    pub inner_family_kind: Option<RedbInnerFamilyKind>,
    /// Optional confined storage-failure kind (`Some` when `cause_kind == Storage`).
    pub storage_failure_kind: Option<RedbStorageFailureKind>,
    /// Optional inner `clock-port` disposition (`Some` when `cause_kind == Clock`).
    pub inner_clock_disposition: Option<ClockDisposition>,
    /// Optional inner `filesystem-port` disposition (`Some` when `cause_kind == Filesystem`).
    pub inner_filesystem_disposition: Option<FilesystemDisposition>,
    /// Optional inner `at-rest-cipher-port` disposition (`Some` when `cause_kind == AtRestCipher`).
    pub inner_at_rest_disposition: Option<AtRestCipherDisposition>,
    /// Form-descriptor-only unconsumed single-use slot summaries in encounter order (`CR-07`).
    pub unconsumed_slots: Vec<RecoveredSingleUseSlotSummary>,
}

/// Move-only recovery split returned by [`RedbIdempotencyStoreError::split_unconsumed_single_use_inputs`].
pub struct RedbIdempotencyStoreErrorSplit {
    /// Original [`RedbIdempotencyStoreError`] retaining disposition, operation context, and uniquely owned cause with empty `unconsumed_single_use_slots`.
    pub error_without_inputs: RedbIdempotencyStoreError,
    /// Extracted move-only unconsumed single-use custody slots in encounter order (`CR-07`).
    pub recovered_slots: Vec<SingleUseCustodySlot>,
}

/// Infallible pre-custody constructor parameters for [`RedbIdempotencyStoreError::from_pre_custody`].
pub struct PreCustodyRedbErrorParams {
    /// Pre-custody disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: IdempotencyStorePreCustodyDisposition,
    /// Validated operation error context.
    pub operation_context: RedbOperationErrorContext,
    /// Typed failure cause whose `Storage` table aligns automatically with `operation_context`.
    pub cause: RedbTypedFailureCause,
    /// Unconsumed move-only single-use custody slots preserved in encounter order (`CR-07`).
    pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Infallible zero-slot post-custody constructor parameters for [`RedbIdempotencyStoreError::from_post_custody`].
#[derive(Debug, PartialEq, Eq)]
pub struct PostCustodyRedbErrorParams {
    /// Post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
    pub disposition: IdempotencyStorePostCustodyDisposition,
    /// Validated operation error context.
    pub operation_context: RedbOperationErrorContext,
    /// Typed failure cause whose `Storage` table aligns automatically with `operation_context`.
    pub cause: RedbTypedFailureCause,
}

/// Fallible unvalidated-boundary constructor parameters for [`RedbIdempotencyStoreError::try_new`].
pub struct RedbIdempotencyStoreErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: IdempotencyStoreDisposition,
    /// Validated operation error context.
    pub operation_context: RedbOperationErrorContext,
    /// Uniquely owned member failure cause.
    pub cause: RedbIdempotencyStoreCause,
    /// Unconsumed move-only single-use custody slots preserved on pre-custody outcomes (`CR-07`).
    pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}

/// Uniquely owned, thread-safe concrete member error for `adapter-idempotency-store-redb` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero vendor `redb` types, zero raw secret bytes).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, CR-07@v3, BRANCH-ERROR-FROM-PRE-CUSTODY, BRANCH-ERROR-SLOT-SUMMARIES-AND-INSTRUMENTATION, BRANCH-ERROR-INTO-FAMILY-PRE-CUSTODY
/// // Contract: RedbIdempotencyStoreError::from_pre_custody preserves unconsumed single-use custody slots, projects a secret-free instrumentation_view, and lifts into IdempotencyStoreError preserving member downcasting and by-move single-use recovery.
/// // Arrange: a StageScope AcquireStageLease context, a CustodyProtected SingleUseCustodySlot, and a Storage KeyValueStorage failure cause.
/// // Act: construct via from_pre_custody, read instrumentation_view, lift via into_family_error, and split recovered inputs from the lifted IdempotencyStoreError.
/// // Assert: instrumentation_view reports Redb/KeyValueStorage and 1 slot summary, lifted IdempotencyStoreError downcasts to RedbIdempotencyStoreError, and 1 single-use raw wrapper is recovered intact.
/// use adapter_idempotency_store_redb::error::{
///     PreCustodyRedbErrorParams, RedbErrorCauseKind, RedbIdempotencyStoreError,
///     RedbOperationErrorContext, RedbOperationErrorContextNewParams, RedbStageTargetContext,
///     RedbStorageFailureKind, RedbTypedFailureCause, RedbTypedOperationContext,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use idempotency_store_port::declaration::{
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, SingleUseCustodySlot,
///     SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
/// };
/// use idempotency_store_port::error::{
///     IdempotencyStoreDisposition, IdempotencyStorePreCustodyDisposition,
///     IdempotencyStoreStageOperationKind,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::IdentitySigningKey { declared_byte_length: 4 };
/// let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
///         },
///     )?),
/// })?;
/// let slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
///     slot_index: 2,
///     slot_form: SingleUseCustodySlotForm::RawWrapper(single_use_form),
///     value: SingleUseCustodyValue::RawWrapper(wrapper),
/// })
/// .map_err(|err| err.reason().clone())?;
/// let context = RedbOperationErrorContext::new(RedbOperationErrorContextNewParams {
///     target: RedbTypedOperationContext::StageScope {
///         operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
///         target: RedbStageTargetContext::Unscoped,
///     },
/// });
///
/// // Act
/// let error = RedbIdempotencyStoreError::from_pre_custody(PreCustodyRedbErrorParams {
///     disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
///     operation_context: context,
///     cause: RedbTypedFailureCause::Storage {
///         failure_kind: RedbStorageFailureKind::KeyValueStorage,
///         use_context_table: true,
///     },
///     unconsumed_single_use_slots: vec![slot],
/// });
/// let view = error.instrumentation_view();
/// let family_error = error.into_family_error();
/// let split = family_error.split_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(view.member_identifier, IdempotencyStoreIdentifier::Redb);
/// assert_eq!(view.disposition, IdempotencyStoreDisposition::PreEffectFailure);
/// assert_eq!(view.table_kind, Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes));
/// assert_eq!(view.cause_kind, RedbErrorCauseKind::Storage);
/// assert_eq!(view.storage_failure_kind, Some(RedbStorageFailureKind::KeyValueStorage));
/// assert_eq!(view.unconsumed_slots.len(), 1);
/// assert_eq!(split.recovered_inputs.total_slot_count(), 1);
/// assert_eq!(split.recovered_inputs.raw_wrappers[0].slot_index, 2);
/// let member = split
///     .error_without_inputs
///     .downcast_member_source::<RedbIdempotencyStoreError>()
///     .expect("lifted family error preserves downcastable RedbIdempotencyStoreError");
/// assert_eq!(member.cause_kind(), RedbErrorCauseKind::Storage);
/// assert!(!member.has_unconsumed_single_use_inputs());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct RedbIdempotencyStoreError {
    pub(super) disposition: IdempotencyStoreDisposition,
    pub(super) operation_context: RedbOperationErrorContext,
    pub(super) cause: RedbIdempotencyStoreCause,
    pub(super) unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
}
