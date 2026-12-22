//! Public closed reconciliation outcome classification, per-record outcome records, entry, and pass report types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, ObservedSettlementFactKind, StageIdempotencyKey,
};
use idempotency_store_port::error::{IdempotencyStoreError, RecoveredSingleUseInputs};
use idempotency_store_port::port::SettledStageReplay;

use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageIdentifier, ResolutionStageOperationKind,
    ResolutionStageOutput, ResolutionStageOutputForm,
};
use crate::error::ResolutionStageError;

use super::interface_errors::ResolutionStageUnresolvableCause;

/// Closed per-record reconciliation outcome identifier ordered strictly in ascending declaration order (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageReconcileOutcomeKind {
    /// Reclaimed lease re-executed and settled committed `OutputProducts`.
    SettledOutput,
    /// Reclaimed lease observed a definitive failure and settled a data-only `ObservedServiceSettlement` record.
    SettledObservedFailure,
    /// Prior holder had already settled committed `OutputProducts`.
    AlreadySettledOutput,
    /// Prior holder had already settled a data-only `ObservedServiceSettlement` failure record.
    AlreadySettledObservedFailure,
    /// Concurrent active holder owns a live unexpired lease for the stage key.
    DeferredLiveLeaseConflict,
    /// Reclaimed lease encountered a pre-effect or retryable refusal; durable custody stays in flight.
    DeferredForRetry,
    /// Record could not be reconciled safely and is flagged for operator escalation via `operator-escalation-port`.
    UnresolvableForEscalation,
}

/// Per-record outcome payload for a reclaimed lease whose stage execution settled committed `OutputProducts` (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledSettledOutput {
    /// Prior lapsed [`FencingToken`] superseded by reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Authoritative [`FencingToken`] under which `OutputProducts` settled.
    pub settled_fencing_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Validated committed [`ResolutionStageOutput`] (`EnqueuedGrantRequestBatch` or `PrefetchedSetMatch`).
    pub stage_output: ResolutionStageOutput,
}

/// Move-only per-record outcome payload for a reclaimed lease that settled a data-only `ObservedServiceSettlement` failure record while preserving the live [`ResolutionStageError`] and once-released single-use inputs (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
pub struct ReconciledObservedFailure {
    /// Prior lapsed [`FencingToken`] superseded by reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Authoritative [`FencingToken`] under which the observed failure settled.
    pub settled_fencing_token: FencingToken,
    /// Settled data-only [`ObservedSettlementFactKind`].
    pub observed_fact_kind: ObservedSettlementFactKind,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Live [`ResolutionStageError`] (including any opaque member source) preserved completely unchanged.
    pub stage_error: Box<ResolutionStageError>,
    /// Single-use inputs released once by move on `NoEffectObserved` (empty on non-`NoEffectObserved` facts).
    pub released_unconsumed_inputs: RecoveredSingleUseInputs,
}

/// Per-record outcome payload when `ResumeStageByKey` returned an already-settled `OutputProducts` replay (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledAlreadySettledOutput {
    /// Settled `OutputProducts` replay returned by the store.
    pub settled_replay: SettledStageReplay,
}

/// Move-only per-record outcome payload when `ResumeStageByKey` returned an already-settled `ReplayedFailure` error (`XA-03`).
#[derive(Debug, PartialEq, Eq)]
pub struct ReconciledAlreadySettledFailure {
    /// Upstream [`IdempotencyStoreError`] carrying `IdempotencyStoreRefusalDetail::ReplayedFailure` unchanged.
    pub store_error: Box<IdempotencyStoreError>,
}

/// Move-only per-record outcome payload when `ResumeStageByKey` observed an active `LiveLeaseConflict` (`XA-03`).
#[derive(Debug, PartialEq, Eq)]
pub struct ReconciledLiveLeaseConflict {
    /// Upstream [`IdempotencyStoreError`] carrying `IdempotencyStoreRefusalDetail::LiveLeaseConflict` unchanged.
    pub store_error: Box<IdempotencyStoreError>,
}

/// Move-only per-record outcome payload when `IResolutionStagePort::invoke` returned a retryable pre-effect failure or lease/claim conflict while durable custody stays in flight (`XA-03`, `PR-10`, `PR-11`).
#[derive(Debug, PartialEq, Eq)]
pub struct ReconciledDeferredRetry {
    /// Prior lapsed [`FencingToken`] superseded by reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Newly reclaimed [`FencingToken`] whose lease will lapse for the next retry or completer pass.
    pub reclaimed_fencing_token: FencingToken,
    /// Live [`ResolutionStageError`] (including any opaque member source) preserved completely unchanged.
    pub stage_error: Box<ResolutionStageError>,
}

/// Move-only per-record outcome payload flagging an unresolvable lapsed record for `operator-escalation-port` (`XA-03`).
#[derive(Debug, PartialEq, Eq)]
pub struct ReconciledUnresolvableRecord {
    /// Prior lapsed [`FencingToken`] when known from scan summary or reclamation.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Reclaimed [`FencingToken`] when reclamation completed ahead of failure.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Exact secret-free [`ResolutionStageUnresolvableCause`] explaining why reconciliation halted for this record.
    pub cause: ResolutionStageUnresolvableCause,
}

/// Move-only closed per-record reconciliation outcome sum (`XA-03`).
#[derive(PartialEq, Eq)]
pub enum ResolutionStageReconcileOutcome {
    /// Reclaimed lease re-executed and settled committed `OutputProducts`.
    SettledOutput(Box<ReconciledSettledOutput>),
    /// Reclaimed lease settled a data-only `ObservedServiceSettlement` failure record.
    SettledObservedFailure(Box<ReconciledObservedFailure>),
    /// Record had already settled committed `OutputProducts`.
    AlreadySettledOutput(Box<ReconciledAlreadySettledOutput>),
    /// Record had already settled a data-only `ObservedServiceSettlement` failure record.
    AlreadySettledObservedFailure(Box<ReconciledAlreadySettledFailure>),
    /// Concurrent holder currently holds a live unexpired lease.
    DeferredLiveLeaseConflict(Box<ReconciledLiveLeaseConflict>),
    /// Reclaimed lease encountered a pre-effect or retryable refusal; durable custody stays in flight.
    DeferredForRetry(Box<ReconciledDeferredRetry>),
    /// Record could not be reconciled safely and is flagged for operator escalation.
    UnresolvableForEscalation(Box<ReconciledUnresolvableRecord>),
}

/// Move-only per-record reconciliation entry pairing a narrowed [`ExecutionStageIdempotencyKey`] with its [`ResolutionStageReconcileOutcome`] (`XA-03`).
#[derive(PartialEq, Eq)]
pub struct ResolutionStageReconcileEntry {
    /// Narrowed non-`SagaRun` stage execution idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Closed per-record reconciliation outcome.
    pub outcome: ResolutionStageReconcileOutcome,
}

/// Move-only reconciliation pass report collecting per-record outcomes in ascending `stage_key` order so later failures never drop earlier `released_unconsumed_inputs` (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
#[derive(PartialEq, Eq)]
pub struct ResolutionStageReconcileReport {
    /// Admitted resolution operating mode (`DefaultHedged`).
    pub operating_mode: ResolutionOperatingMode,
    /// Admitted reconcilable operation kind (`EnqueueGrantRequestBatch` or `PrefetchSetMatch`).
    pub operation_kind: ResolutionStageOperationKind,
    /// Selected resolution-stage member identifier.
    pub member_id: ResolutionStageIdentifier,
    /// Deterministic accepted output form descriptor for the reconciled operation.
    pub expected_output_form: ResolutionStageOutputForm,
    /// Observed store/reconciliation Unix timestamp in milliseconds.
    pub observed_at_unix_millis: u64,
    /// Pagination cursor returned by `ListLapsedRecords`, or `None` on `SingleStageKey` or exhausted batch.
    pub next_cursor: Option<StageIdempotencyKey>,
    /// Per-record reconciliation entries ordered by strictly ascending `stage_key`.
    pub entries: Vec<ResolutionStageReconcileEntry>,
}
