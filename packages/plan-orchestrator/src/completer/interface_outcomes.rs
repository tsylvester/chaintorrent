//! Uniquely owned unresolvable causes, operator-escalation dispatch records, per-record outcomes, and pass report types for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use idempotency_store_port::declaration::IdempotencyRecordTableKind;
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, OperatorEscalationIncidentKind, OperatorRecoveryAction,
};
use operator_escalation_port::port::OperatorEscalationOutput;

use crate::saga_runner::SagaRunOutput;

use super::interface::{
    CompleterEscalationFailureStage, CompleterIrreversibleFamilyIdentifier, CompleterPassTargetKind,
};
use super::interface_deps::StageReconcileOutput;

/// Uniquely owned opaque unresolvable cause preserving either an unchanged triggering error or an escalating stage output (`XA-04`, `RO-05`).
pub enum CompleterUnresolvableCause {
    /// Any triggering `OrchestratorError`, `CompleterInternalError`, `IdempotencyStoreError`, or family reconcile error preserved unchanged for typed downcasting.
    OpaqueError(Box<dyn std::error::Error + Send + Sync + 'static>),
    /// Any `Ok(...)` stage reconcile outcome flagging operator escalation, preserved intact with any released single-use custody.
    StageOutcome(Box<StageReconcileOutput>),
}

/// Move-only record confirming successful operator escalation dispatch for an unresolvable incident (`XA-04`, `RO-05`).
pub struct CompleterEscalationRecord {
    /// Closed incident classification (`UnresolvableLease` or `CompensationFailure`).
    pub incident_kind: OperatorEscalationIncidentKind,
    /// Closed irreversible capability attributed to the incident.
    pub failed_capability: EscalatedCapabilityKind,
    /// Closed degraded external dependency classification.
    pub degraded_dependency: DegradedDependencyKind,
    /// Closed compatibility status active when the incident occurred.
    pub compatibility_status: EscalationCompatibilityStatus,
    /// Closed durable job state compatible with `incident_kind`.
    pub durable_job_state: EscalatedDurableJobState,
    /// Closed safe non-bypass operator recovery action.
    pub recovery_action: OperatorRecoveryAction,
    /// Deterministic `InnerFamilyCall` child key used to deduplicate operator escalation.
    pub escalation_key: StageIdempotencyKey,
    /// Acknowledged secret-free receipt output returned by `call_operator_escalation`.
    pub escalation_receipt: OperatorEscalationOutput,
    /// Whether `SagaOperatorAlertState::AlertDispatched` was checkpointed on `SagaRuns`.
    pub saga_alert_checkpointed: bool,
    /// Unchanged underlying unresolvable cause preserved for typed downcasting or stage-output inspection.
    pub unresolvable_cause: CompleterUnresolvableCause,
}

/// Move-only record preserving both the original unresolvable cause and the escalation dispatch failure (`XA-04`, `RO-05`).
pub struct CompleterEscalationFailureRecord {
    /// Exact escalation stage where dispatch or checkpointing failed.
    pub failure_stage: CompleterEscalationFailureStage,
    /// Closed incident classification attempted for escalation.
    pub incident_kind: OperatorEscalationIncidentKind,
    /// Closed irreversible capability attributed to the incident.
    pub failed_capability: EscalatedCapabilityKind,
    /// Closed degraded external dependency classification.
    pub degraded_dependency: DegradedDependencyKind,
    /// Closed durable job state compatible with `incident_kind`.
    pub durable_job_state: EscalatedDurableJobState,
    /// Closed safe non-bypass operator recovery action.
    pub recovery_action: OperatorRecoveryAction,
    /// Already-acknowledged escalation receipt when `SagaAlertCheckpoint` failed after alert delivery.
    pub escalation_receipt: Option<OperatorEscalationOutput>,
    /// Uniquely owned escalation dispatch or checkpoint error preserved unchanged for typed downcasting.
    pub dispatch_error: Box<dyn std::error::Error + Send + Sync + 'static>,
    /// Unchanged underlying unresolvable cause preserved for typed downcasting or stage-output inspection.
    pub unresolvable_cause: CompleterUnresolvableCause,
}

/// Closed per-entry operator escalation dispatch outcome inside [`StageBatchEscalationRecord`].
#[derive(Debug)]
pub enum StageBatchEscalationDispatch {
    /// Operator escalation succeeded and returned an acknowledgement receipt.
    Dispatched(Box<CompleterEscalationRecord>),
    /// Operator escalation failed while preserving both the underlying cause and dispatch error.
    DispatchFailed(Box<CompleterEscalationFailureRecord>),
}

/// Intact batch stage reconciliation report paired with every per-entry operator escalation dispatch outcome (`XA-03`, `XA-04`).
#[derive(Debug)]
pub struct StageBatchEscalationRecord {
    /// Intact batch stage reconciliation output from `FirstFinderStage`, `IdentityStage`, `InstallStage`, or `ResolutionStage`.
    pub stage_output: StageReconcileOutput,
    /// Ordered per-entry operator escalation dispatch results emitted for unresolvable records in `stage_output`.
    pub escalations: Vec<StageBatchEscalationDispatch>,
}

/// Move-only closed nine-arm per-record outcome accumulated inside [`CompleterPassReport::entries`].
pub enum CompleterRecordOutcome {
    /// Lapsed provisional saga run converged via `run_saga(ReconcileLapsed)`.
    SagaConverged(Box<SagaRunOutput>),
    /// Lapsed stage lease settled cleanly through its owning irreversible family reconciler.
    StageReconciled(Box<StageReconcileOutput>),
    /// Batch-mode stage reconciler returned a report carrying one or more unresolvable entries escalated to the operator.
    StageBatchWithEscalations(Box<StageBatchEscalationRecord>),
    /// Lapsed `EscalatedUnresolvable` saga run already had `SagaEscalationState::AlertDispatched`.
    AlreadyEscalatedDispatched,
    /// Active live worker lease or transient pending state deferred without false operator escalation.
    DeferredLiveLease,
    /// Targeted record was absent or already purged from durable storage.
    SkippedAbsent,
    /// Unvisited record abandoned because `drain_deadline` elapsed without renewing any unsettled lease.
    DeferredDrainDeadline,
    /// Unresolvable record was escalated to the operator via `call_operator_escalation`.
    EscalatedToOperator(Box<CompleterEscalationRecord>),
    /// Escalating an unresolvable record failed while preserving both the original cause and dispatch error.
    EscalationDispatchFailed(Box<CompleterEscalationFailureRecord>),
}

/// Per-record reconciliation, deferral, skip, or escalation entry accumulated in [`CompleterPassReport::entries`].
#[derive(Debug)]
pub struct CompleterRecordEntry {
    /// Reconciled, deferred, skipped, or escalated record key.
    pub record_key: StageIdempotencyKey,
    /// Durable table kind (`SagaRuns` or `StageLeasesAndOutcomes`) owning this record.
    pub table_kind: IdempotencyRecordTableKind,
    /// Optional irreversible family identifier when the entry targets a stage reconciler.
    pub family: Option<CompleterIrreversibleFamilyIdentifier>,
    /// Optional lapsed [`FencingToken`] observed during batch scanning.
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Move-only per-record outcome.
    pub outcome: CompleterRecordOutcome,
}

/// Completed bounded pass report returned by [`super::reconcile_lapsed_leases`] (`XA-03`, `XA-04`, `RO-05`).
pub struct CompleterPassReport {
    /// Executed pass target kind (`SagaRunsBatch`, `StageLeasesBatch`, or `DirectStageReconcile`).
    pub target_kind: CompleterPassTargetKind,
    /// Durable table kind scanned or targeted (`SagaRuns` or `StageLeasesAndOutcomes`).
    pub table_kind: IdempotencyRecordTableKind,
    /// Run-level `SagaRun` idempotency key for this completer pass.
    pub completer_run_key: StageIdempotencyKey,
    /// `clock-port`-issued pass start timestamp in Unix milliseconds.
    pub started_at_unix_millis: u64,
    /// `clock-port`-issued pass completion timestamp in Unix milliseconds.
    pub completed_at_unix_millis: u64,
    /// Store clock observation timestamp returned by `ListLapsedRecords`, or `None` on direct/pre-scan-abandoned passes.
    pub store_observed_at_unix_millis: Option<u64>,
    /// Pagination cursor preserved verbatim from `ListLapsedRecords` when more lapsed records remain.
    pub next_cursor: Option<StageIdempotencyKey>,
    /// Whether `drain_deadline` was reached during this pass.
    pub drain_deadline_reached: bool,
    /// Ordered per-record reconciliation, deferral, skip, and escalation outcomes.
    pub entries: Vec<CompleterRecordEntry>,
}
