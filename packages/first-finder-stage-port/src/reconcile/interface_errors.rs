//! Uniquely owned secret-free constructor validation and local reconciliation source error surfaces for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
    SingleUseCustodySlotForm,
};

use crate::declaration::FirstFinderStageFinalityMode;
use crate::port::FirstFinderStageLifecycleAction;

use super::interface_identifiers::{
    FirstFinderDurableBootstrapPhase, FirstFinderStageReconcileDomain,
};

/// Uniquely owned secret-free boundary validation error returned by reconciliation identifier and input constructors (`XA-03`, `FF-03` to `FF-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderStageReconcileValidationError {
    /// Boundary text name matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain whose text admission refused `unrecognized_name`.
        domain: FirstFinderStageReconcileDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Closed identifier domain whose wire-code admission refused `wire_code`.
        domain: FirstFinderStageReconcileDomain,
        /// Unrecognized or reserved wire code byte.
        wire_code: u8,
    },
    /// Synchronous `ForegroundCasServe` carries no durable idempotency key or lease to reconcile (`FF-03`).
    ForegroundPhaseNotDurable,
    /// Requested `FinalizeProvisional` or `CompensateProvisional` lifecycle action is disallowed on a `Terminal` or `Resumable` durable phase (`FF-05`, `FF-06`, `FF-07`).
    LifecycleActionDisallowedForPhase {
        /// Narrowed durable bootstrap phase that refused `lifecycle_action`.
        phase: FirstFinderDurableBootstrapPhase,
        /// Finality mode of `phase` (`Terminal` or `Resumable`).
        finality_mode: FirstFinderStageFinalityMode,
        /// Disallowed lifecycle action (`FinalizeProvisional` or `CompensateProvisional`).
        lifecycle_action: FirstFinderStageLifecycleAction,
    },
    /// Store plan parameters omitted `IdempotencyRecordTableKind::StageLeasesAndOutcomes` table authority (`XA-03`).
    MissingStageTableAdmission,
    /// Store plan parameters omitted `IdempotencyStoreOperationKind::ResumeStageByKey` operation authority (`XA-03`).
    MissingResumeOperationAdmission,
    /// Configured `max_records_per_pass` was `0` or exceeded `MAX_SCAN_BATCH_RECORDS` (`XA-03`).
    ScanBatchLimitOutOfBounds {
        /// Rejected `max_records_per_pass` value.
        actual_records: u16,
        /// Inclusive maximum admitted scan batch size (`MAX_SCAN_BATCH_RECORDS`).
        max_records: u16,
    },
    /// Caller `call_started_at_unix_millis` was below `MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`, `XA-03`).
    ZeroCallStartTimestamp,
    /// Targeted `custodied_input_slots` count exceeded `MAX_SINGLE_USE_CUSTODY_SLOTS` (`XA-03`, `FF-04`).
    CustodiedInputSlotsExceedMaximum {
        /// Rejected custodied slot count.
        actual_count: usize,
        /// Inclusive maximum admitted custody slot count (`MAX_SINGLE_USE_CUSTODY_SLOTS`).
        max_count: usize,
    },
    /// Targeted custody slot failed durable custody eligibility (for example `SecretCustodyClass::MemoryOnly`, `XA-03`, `FF-04`, `FF-06`).
    IneligibleCustodiedInputSlot {
        /// Zero-based positional slot index of the rejected custody slot descriptor.
        slot_index: usize,
        /// Rejected closed [`SingleUseCustodySlotForm`] descriptor.
        slot_form: SingleUseCustodySlotForm,
        /// Upstream [`IdempotencyStoreDeclarationError`] preserved intact and surfaced via `std::error::Error::source`.
        source: Box<IdempotencyStoreDeclarationError>,
    },
}

/// Uniquely owned secret-free local source error boxed as opaque `FirstFinderStageMemberSource` inside [`crate::error::FirstFinderStageError`] on pre-reconciliation local scope or store-scan framing violations (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderStageReconcileSourceError {
    /// Targeted execution key carried an execution scope not admitted by the pass's lifecycle action.
    TargetKeyScopeDisallowed {
        /// Targeted narrowed execution idempotency key.
        stage_key: ExecutionStageIdempotencyKey,
        /// Execution scope carried by `stage_key`.
        scope_kind: ExecutionIdempotencyScopeKind,
        /// Pass lifecycle action that refused `scope_kind`.
        lifecycle_action: FirstFinderStageLifecycleAction,
    },
    /// Store scan (`ListLapsedRecords`) returned an `IdempotencyStoreOutput` arm belonging to another operation.
    UnexpectedStoreScanOutput {
        /// Expected store operation (`ListLapsedRecords`).
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual store operation emitted by the returned output arm.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Store scan (`ListLapsedRecords`) returned a response for a table other than `StageLeasesAndOutcomes`.
    UnexpectedStoreScanTable {
        /// Unexpected durable record table kind returned by `LapsedRecordsListedResponse`.
        actual_table: IdempotencyRecordTableKind,
    },
}
