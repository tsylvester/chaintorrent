//! Secret-free uniquely owned validation and reconciliation error types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyPrimitiveError, InputFingerprint,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::IdempotencyStoreError;

use crate::acceptance::LifecycleCompositionRefusal;
use crate::declaration::{
    LifecycleDeclarationError, LifecycleIdentifier, LifecycleInspectionOperation,
    LifecycleOperationKind, LifecycleTargetKind, LifecycleUnitName,
};
use crate::error::LifecycleError;

/// Secret-free validation, store-conformance, and inspection-conformance error raised by [`super::reconcile_lifecycle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleReconcileValidationError {
    /// Caller supplied an uninitialized zero `observed_at_unix_millis` timestamp (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroObservationTimestamp,
    /// Caller supplied a zero-width `scan_batch_limit` for `ListLapsedRecords`.
    ScanBatchZero,
    /// Requested OS lifecycle member was unregistered or miskeyed inside `deps.lifecycle_members`.
    UnselectedMember {
        /// Requested OS lifecycle member identifier.
        identifier: LifecycleIdentifier,
    },
    /// Reconciliation was invoked on a read-only inspection stage plan holding zero durable leases.
    ReadOnlyInspection {
        /// Disallowed read-only inspection operation.
        operation: LifecycleInspectionOperation,
    },
    /// `stage_key.execution_scope_kind()` disagreed with `accepted_forms.admitted_execution_scopes`.
    ExecutionScopeMismatch {
        /// Reconciled lifecycle operation kind.
        operation: LifecycleOperationKind,
        /// Disagreeing non-`SagaRun` execution scope carried by `stage_key`.
        actual_scope: ExecutionIdempotencyScopeKind,
    },
    /// Caller-supplied `target_command` failed receipt decoding or optional `KMAC256` input-fingerprint derivation.
    TargetCommand(LifecycleDeclarationError),
    /// Persisted lapsed-record single-use custody slots disagreed in count or `RawWrapper` form with `accepted_forms`.
    CustodySlotMismatch {
        /// Expected custodied single-use slot count (`0` or `1`).
        expected_slots: usize,
        /// Actual persisted custodied slot count observed in `LapsedStageLeaseSummary`.
        actual_slots: usize,
    },
    /// Recorded stage `InputFingerprint` disagreed with `expected_fingerprint` or command-only computed fingerprint.
    RecordedFingerprintMismatch {
        /// Composite `InputFingerprint` recorded in the durable idempotency store.
        recorded: InputFingerprint,
        /// Expected or command-computed `InputFingerprint` that disagreed with `recorded`.
        computed: InputFingerprint,
    },
    /// `call_idempotency_store` returned an unexpected response variant or non-conformant settled payload shape.
    UnexpectedStoreOutput {
        /// Store operation kind requested by reconciliation.
        expected_operation: IdempotencyStoreOperationKind,
        /// Store operation kind reflected by the returned output envelope.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Replayed, host-inspected, or port-resumed [`crate::declaration::LifecycleOutcomeProduct`] failed receipt conformance decoding.
    SettledOutcomeDecode(LifecycleDeclarationError),
    /// Assembling durable [`idempotency_store_port::declaration::IdempotencyOutcomeRecord`] failed validation.
    OutcomeRecordAssembly(IdempotencyStoreDeclarationError),
    /// Deriving the deterministic inspection child key or assembling `SettlementOutcomeEnvelope` / `ObservedServiceSettlement` failed.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Read-only host inspection returned an outcome targeting a different resource kind or unit name than `target_command`.
    UnexpectedInspectionTarget {
        /// Expected lifecycle resource target kind.
        expected_target: LifecycleTargetKind,
        /// Actual lifecycle resource target kind reported by inspection.
        actual_target: LifecycleTargetKind,
        /// Expected canonical OS unit or lock name.
        expected_unit: LifecycleUnitName,
        /// Actual canonical OS unit or lock name reported by inspection.
        actual_unit: LifecycleUnitName,
    },
}

/// Move-only uniquely owned thread-safe error surface for [`super::reconcile_lifecycle`] preserving callee errors intact.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-DEBUG-DISPLAY-AND-ERROR-RECOVERY
/// // Contract: LifecycleReconcileError surfaces inner errors via Error::source and preserves LifecycleError unchanged across borrow and consuming extractors.
/// // Arrange: a LifecycleReconcileError::LifecyclePort wrapping a pre-effect LifecycleError carrying a custom thread-safe adapter error.
/// // Act: inspect Error::source, lifecycle_error(), idempotency_store_error(), Display, and move out via into_lifecycle_error().
/// // Assert: source() is Some, lifecycle_error() borrows the inner error, idempotency_store_error() is None, Display cites "lifecycle", and into_lifecycle_error() recovers the downcastable adapter error intact.
/// use std::error::Error;
/// use std::fmt::{Display, Formatter};
///
/// use lifecycle_port::error::{
///     LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
///     LifecyclePreCustodyDisposition,
/// };
/// use lifecycle_port::reconcile::LifecycleReconcileError;
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct SupervisorIpcError(&'static str);
/// impl Display for SupervisorIpcError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         f.write_str(self.0)
///     }
/// }
/// impl Error for SupervisorIpcError {}
///
/// // Arrange
/// let port_err = LifecycleError::new(LifecycleErrorVerifiedParams {
///     spec: LifecycleErrorSpec::PreCustodyMemberSource {
///         disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
///         member_source: Box::new(SupervisorIpcError("bus-disconnected")),
///         unconsumed_authorization: None,
///     },
/// });
/// let reconcile_err = LifecycleReconcileError::LifecyclePort(Box::new(port_err));
///
/// // Act
/// let has_source = reconcile_err.source().is_some();
/// let has_port_ref = reconcile_err.lifecycle_error().is_some();
/// let has_store_ref = reconcile_err.idempotency_store_error().is_some();
/// let displayed = reconcile_err.to_string();
/// let recovered = reconcile_err.into_lifecycle_error();
///
/// // Assert
/// assert!(has_source);
/// assert!(has_port_ref);
/// assert!(!has_store_ref);
/// assert!(displayed.contains("lifecycle"));
/// assert_eq!(
///     recovered
///         .as_ref()
///         .and_then(LifecycleError::downcast_member_source::<SupervisorIpcError>),
///     Some(&SupervisorIpcError("bus-disconnected"))
/// );
/// ```
#[derive(Debug, PartialEq, Eq)]
pub enum LifecycleReconcileError {
    /// Local pre-call intake, store-summary, or inspection-conformance validation refusal.
    Validation(Box<LifecycleReconcileValidationError>),
    /// Pre-call `accept_lifecycle` composition refusal preserved intact.
    Acceptance(LifecycleCompositionRefusal),
    /// Callee `idempotency-store-port` family error preserved intact.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Callee `ILifecyclePort` family error preserved intact.
    LifecyclePort(Box<LifecycleError>),
}
