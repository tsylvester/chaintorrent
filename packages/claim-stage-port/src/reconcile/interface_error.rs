//! Uniquely owned thread-safe [`ClaimStageReconcileError`] enum for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, ServiceDeduplicationForm,
};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::acceptance::ClaimStageCompositionRefusal;
use crate::declaration::{
    ClaimStageIdentifier, ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
};
use crate::error::ClaimStageError;

/// Uniquely owned (`!Clone`, `!Copy`, zero `Arc`/`Rc`), thread-safe (`Send + Sync + 'static`), secret-free error returned directly from [`super::reconcile_claim_stage`] (`XA-03`, `PC-03` to `PC-07`, `CD-06`, `LC-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, BRANCH-ERROR-DISPOSITION-PRE-DISPATCH, BRANCH-ERROR-EXTRACTORS-AND-SOURCE, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE@v3
/// // Contract: locally originated pre-dispatch ClaimStageReconcileError classifies as PreDispatchRefusal without escalation, returns None from source() and extractors, and formats secret-free Display/Debug text.
/// // Arrange: ClaimStageReconcileError::ZeroStartTimestamp.
/// // Act: inspect disposition(), requires_operator_escalation(), source(), Display/Debug output, and into_claim_stage_error().
/// // Assert: disposition is PreDispatchRefusal, requires_operator_escalation is false, source is None, Display and Debug text include pre_dispatch_refusal and ZeroStartTimestamp, and extractor returns None.
/// use std::error::Error;
/// use claim_stage_port::reconcile::{
///     ClaimStageReconcileError, ClaimStageReconcileFailureDisposition,
/// };
///
/// // Arrange
/// let err = ClaimStageReconcileError::ZeroStartTimestamp;
///
/// // Act
/// let disp = err.disposition();
/// let escalate = err.requires_operator_escalation();
/// let has_source = err.source().is_some();
/// let rendered = format!("{err}");
/// let debug_rendered = format!("{err:?}");
/// let extracted = err.into_claim_stage_error();
///
/// // Assert
/// assert_eq!(disp, ClaimStageReconcileFailureDisposition::PreDispatchRefusal);
/// assert!(!escalate);
/// assert!(!has_source);
/// assert!(rendered.contains("pre_dispatch_refusal"));
/// assert!(debug_rendered.contains("pre_dispatch_refusal"));
/// assert!(debug_rendered.contains("ZeroStartTimestamp"));
/// assert!(extracted.is_none());
/// ```
#[derive(PartialEq, Eq)]
pub enum ClaimStageReconcileError {
    /// Caller-supplied `reconcile_started_at_unix_millis` is below `MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
    ZeroStartTimestamp,
    /// Selected `member_id` is absent from `deps.claim_members`.
    UnselectedMember {
        /// Requested [`ClaimStageIdentifier`] missing from the member map.
        member_id: ClaimStageIdentifier,
    },
    /// Registered member's `declaration.member_id()` disagrees with the requested `member_id`.
    RegisteredMemberMismatch {
        /// Requested [`ClaimStageIdentifier`] key.
        requested_member_id: ClaimStageIdentifier,
        /// Member identifier declared on the registered member.
        declaration_member_id: ClaimStageIdentifier,
    },
    /// Pre-dispatch `admit_claim_stage_composition` refused the member declaration, plan parameters, or input forms.
    Acceptance(ClaimStageCompositionRefusal),
    /// `payload.stage_key.execution_scope_kind()` disagrees with `admitted_output_forms.execution_scope`.
    StageKeyScopeMismatch {
        /// Admitted durable execution scope from `admit_claim_stage_composition`.
        expected_scope: ExecutionIdempotencyScopeKind,
        /// Execution scope carried by `payload.stage_key`.
        actual_scope: ExecutionIdempotencyScopeKind,
    },
    /// `payload.deduplication_identity` disagrees with `admitted_output_forms` on operation or `CAIP-2` chain namespace.
    DeduplicationPlanMismatch {
        /// Admitted [`ClaimStageOperation`].
        expected_operation: ClaimStageOperation,
        /// Operation carried by `payload.deduplication_identity`.
        actual_operation: ClaimStageOperation,
        /// Admitted [`Caip2ChainNamespace`].
        expected_namespace: Caip2ChainNamespace,
        /// Chain namespace carried by `payload.deduplication_identity`.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Intact [`IdempotencyStoreError`] surfaced unchanged from `call_idempotency_store` preserving opaque member-source downcasting and unconsumed custody slots.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Intact [`ClaimStageError`] surfaced unchanged from `IClaimStagePort::observe_settlement` or `IClaimStagePort::invoke` preserving opaque member-source downcasting and unconsumed single-use inputs.
    ClaimStage(Box<ClaimStageError>),
    /// `call_idempotency_store` returned an [`idempotency_store_port::port::IdempotencyStoreOutput`] variant for an unexpected store operation.
    UnexpectedStoreOutput {
        /// Expected [`IdempotencyStoreOperationKind`].
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual [`IdempotencyStoreOperationKind`] observed on the returned store output.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Reclaimed in-flight stage record carried `recorded_deduplication == None`, preventing safe outside-service observation.
    MissingRecordedDeduplication {
        /// Reclaimed [`ExecutionStageIdempotencyKey`] (boxed to keep [`ClaimStageReconcileError`] below `clippy::result_large_err`).
        stage_key: Box<ExecutionStageIdempotencyKey>,
        /// Admitted [`ClaimStageOperation`].
        operation: ClaimStageOperation,
        /// Monotonically advanced [`FencingToken`] issued by reclamation.
        active_fencing_token: FencingToken,
    },
    /// Reclaimed in-flight stage record's `recorded_deduplication` disagrees with `payload.deduplication_identity`.
    RecordedDeduplicationMismatch {
        /// Reclaimed [`ExecutionStageIdempotencyKey`] (boxed to keep [`ClaimStageReconcileError`] below `clippy::result_large_err`).
        stage_key: Box<ExecutionStageIdempotencyKey>,
        /// Admitted [`ClaimStageOperation`].
        operation: ClaimStageOperation,
        /// Closed form descriptor of the conflicting recorded deduplication identity.
        recorded_form: ServiceDeduplicationForm,
    },
    /// Observed or re-executed [`crate::port::ClaimStageOutput`] disagrees with `admitted_output_forms` on operation or `output_slot_forms()`.
    ObservedOutputFormMismatch {
        /// Reconciled [`ExecutionStageIdempotencyKey`] (boxed to keep [`ClaimStageReconcileError`] below `clippy::result_large_err`).
        stage_key: Box<ExecutionStageIdempotencyKey>,
        /// Expected admitted [`ClaimStageOperation`].
        expected_operation: ClaimStageOperation,
        /// Actual [`ClaimStageOperation`] projected from the stage output.
        actual_operation: ClaimStageOperation,
        /// Expected admitted output slot form descriptors.
        expected_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>,
        /// Actual output slot form descriptors projected from the stage output.
        actual_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>,
    },
    /// Observed data-only refusal carries a `SettlementOutcomeRecordVersion` below `admitted_output_forms.outcome_record_version`.
    ObservedVersionDowngraded {
        /// Reconciled [`ExecutionStageIdempotencyKey`] (boxed to keep [`ClaimStageReconcileError`] below `clippy::result_large_err`).
        stage_key: Box<ExecutionStageIdempotencyKey>,
        /// Minimum admitted [`SettlementOutcomeRecordVersion`].
        expected_minimum: SettlementOutcomeRecordVersion,
        /// Actual downgraded [`SettlementOutcomeRecordVersion`].
        actual_version: SettlementOutcomeRecordVersion,
    },
    /// Observed or re-executed settlement timestamp precedes `payload.stage_key.issued_at_unix_millis()`.
    SettlementBeforeStageKey {
        /// Reconciled [`ExecutionStageIdempotencyKey`] (boxed to keep [`ClaimStageReconcileError`] below `clippy::result_large_err`).
        stage_key: Box<ExecutionStageIdempotencyKey>,
        /// Causal lower bound `stage_key.issued_at_unix_millis()`.
        issued_at_unix_millis: u64,
        /// Rejected earlier settlement timestamp in Unix milliseconds.
        settled_at_unix_millis: u64,
    },
    /// Canonical data-only `SettledOutputSlot` or `SingleUseCustodySlot` encoding or `ParameterSetDigest::decode_receipt` failed on an observed or re-executed output.
    ObservedOutputEncodingInvalid {
        /// Reconciled [`ExecutionStageIdempotencyKey`] (boxed to keep [`ClaimStageReconcileError`] below `clippy::result_large_err`).
        stage_key: Box<ExecutionStageIdempotencyKey>,
        /// Admitted [`ClaimStageOperation`].
        operation: ClaimStageOperation,
    },
}
