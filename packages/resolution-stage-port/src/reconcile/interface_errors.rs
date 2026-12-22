//! Public uniquely owned, thread-safe, secret-free per-record unresolvable cause and pass-level reconciliation error types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::acceptance::ResolutionStageCompositionRefusal;
use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageDeclarationError, ResolutionStageIdentifier,
    ResolutionStageOperationKind, ResolutionStageOutputForm,
};
use crate::error::ResolutionStageError;

/// Uniquely owned, thread-safe, secret-free per-record unresolvable cause flagging a lapsed stage record for `operator-escalation-port` (`XA-03`).
#[derive(PartialEq, Eq)]
pub enum ResolutionStageUnresolvableCause {
    /// Upstream `idempotency-store-port` error carried unchanged.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Upstream `resolution-stage-port` error carried unchanged.
    ResolutionStage(Box<ResolutionStageError>),
    /// Upstream `boundary-wrappers::idempotency_primitives` error carried unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream `idempotency-store-port::declaration` error carried unchanged.
    IdempotencyStoreDeclaration(IdempotencyStoreDeclarationError),
    /// Upstream `resolution-stage-port::declaration` error carried unchanged.
    StageDeclaration(ResolutionStageDeclarationError),
    /// Upstream `protocol-products::deployment_identity` receipt-decode error carried unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Emitted stage output operation kind or form descriptor disagreed with the accepted `expected_form`.
    UnexpectedStageOutputForm {
        /// Accepted deterministic output form descriptor computed by composition acceptance.
        expected_form: ResolutionStageOutputForm,
        /// Actual output form descriptor emitted by `IResolutionStagePort::invoke`.
        actual_form: ResolutionStageOutputForm,
    },
    /// Store returned an output variant belonging to a different operation than expected.
    UnexpectedStoreOutput {
        /// Expected `idempotency-store-port` operation kind.
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual operation kind projected from the returned store output.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Scanned lapsed record carried a custodied slot form incompatible with `params.accepted_input_form`.
    IncompatibleCustodiedSlot {
        /// Zero-based positional index of the incompatible custodied slot.
        slot_index: usize,
        /// Incompatible single-use custody slot form descriptor.
        slot_form: SingleUseCustodySlotForm,
    },
    /// Reclaimed or scanned single-use custody slot count diverged from the expected slot count or declared ceiling.
    CustodiedSlotCountMismatch {
        /// Expected custodied slot count or inclusive maximum ceiling.
        expected_count: usize,
        /// Actual custodied slot count returned by the store.
        actual_count: usize,
    },
    /// Reclaimed single-use custody slot at `slot_index` diverged from the expected slot form descriptor.
    CustodiedSlotFormMismatch {
        /// Zero-based positional index of the mismatched custody slot.
        slot_index: usize,
        /// Expected single-use custody slot form descriptor.
        expected_form: SingleUseCustodySlotForm,
        /// Actual single-use custody slot form descriptor returned on `ResumeStageByKey`.
        actual_form: SingleUseCustodySlotForm,
    },
    /// Caller's `reconciled_at_unix_millis` preceded the stage key's `issued_at_unix_millis`.
    TimestampPrecedesKeyIssue {
        /// Stage idempotency key issue timestamp in Unix milliseconds.
        issued_at_unix_millis: u64,
        /// Caller-supplied reconciliation timestamp in Unix milliseconds.
        reconciled_at_unix_millis: u64,
    },
    /// Caller's `reconciled_at_unix_millis` preceded an observed external-service settlement timestamp.
    TimestampPrecedesObservation {
        /// External-service settlement observation timestamp in Unix milliseconds.
        observed_at_unix_millis: u64,
        /// Caller-supplied reconciliation timestamp in Unix milliseconds.
        reconciled_at_unix_millis: u64,
    },
}

/// Uniquely owned, thread-safe, secret-free pass-level error returned ahead of per-record reclamation or when `ListLapsedRecords` itself fails (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
#[derive(PartialEq, Eq)]
pub enum ResolutionStageReconcileError {
    /// Upstream `idempotency-store-port` error returned by `ListLapsedRecords`, carried unchanged.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Family composition acceptance refusal returned by [`crate::acceptance::admit_resolution_stage_composition`], carried unchanged.
    Acceptance(ResolutionStageCompositionRefusal),
    /// Requested `member_id` is absent from `deps.resolution_stage_members` or miskeyed against its declaration.
    UnselectedMember {
        /// Unselected or miskeyed resolution-stage member identifier.
        member_id: ResolutionStageIdentifier,
    },
    /// Caller supplied a zero uninitialized `reconciled_at_unix_millis` timestamp below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroReconciliationTimestamp,
    /// Planned `(operating_mode, operation_kind)` is not a lease-fenced `DefaultHedged` reconcilable write-path operation.
    OperationNotReconcilable {
        /// Planned resolution operating mode.
        operating_mode: ResolutionOperatingMode,
        /// Planned resolution stage operation kind.
        operation_kind: ResolutionStageOperationKind,
    },
    /// Requested `scan_batch_limit` fell outside `[MIN_RECONCILE_SCAN_BATCH_LIMIT, MAX_SCAN_BATCH_RECORDS]`.
    ScanBatchLimitOutOfBounds {
        /// Caller-supplied scan batch limit.
        actual_limit: u16,
        /// Inclusive minimum scan batch limit (`1`).
        min_limit: u16,
        /// Inclusive maximum scan batch limit (`MAX_SCAN_BATCH_RECORDS`).
        max_limit: u16,
    },
    /// Supplied `expected_outcome_form` is not a single canonical slot-`0` `PublicMultiUse` `OutputProducts` schema.
    ExpectedOutcomeFormUnsupported {
        /// Unsupported expected outcome record form descriptor.
        expected_outcome_form: Box<IdempotencyOutcomeRecordForm>,
    },
    /// Supplied `outcome_record_version` fell below `expected_outcome_form.minimum_record_version()`.
    OutcomeRecordVersionBelowMinimum {
        /// Caller-supplied settlement outcome record version.
        requested_version: SettlementOutcomeRecordVersion,
        /// Minimum outcome record version required by `expected_outcome_form`.
        minimum_version: SettlementOutcomeRecordVersion,
    },
    /// Targeted `SingleStageKey` declared more custodied single-use input slots than `MAX_SINGLE_USE_CUSTODY_SLOTS`.
    CustodiedSlotCountExceedsMaximum {
        /// Caller-declared single-use custody slot count.
        actual_count: usize,
        /// Inclusive maximum single-use custody slot count (`MAX_SINGLE_USE_CUSTODY_SLOTS`).
        max_count: usize,
    },
    /// Targeted `SingleStageKey` declared a custodied slot incompatible with `accepted_input_form`.
    IncompatibleCustodiedSlot {
        /// Zero-based positional index of the incompatible custody slot.
        slot_index: usize,
        /// Planned reconcilable stage operation kind.
        operation_kind: ResolutionStageOperationKind,
        /// Incompatible single-use custody slot form descriptor.
        slot_form: SingleUseCustodySlotForm,
    },
    /// `ListLapsedRecords` returned an output variant belonging to a different store operation.
    UnexpectedStoreOutput {
        /// Expected `idempotency-store-port` operation kind (`ListLapsedRecords`).
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual operation kind projected from the returned store output.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// `ListLapsedRecords` returned a cross-table `SagaRuns` response or `SagaRun` record entry.
    UnexpectedLapsedRecordTable {
        /// Expected durable record table kind (`StageLeasesAndOutcomes`).
        expected_table: IdempotencyRecordTableKind,
        /// Actual durable record table kind observed (`SagaRuns`).
        actual_table: IdempotencyRecordTableKind,
    },
}
