//! Typed per-record reconciliation outcomes, uniquely owned escalation causes, copyable escalation summaries, and [`FirstFinderStageReconcileReport`] surface for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken,
    ObservedSettlementOutcome, StageIdempotencyKey,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalKind,
};
use idempotency_store_port::port::SettledOutputSlotClaimEntry;

use crate::declaration::FirstFinderStageIdentifier;
use crate::error::{
    FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderStageDisposition,
    FirstFinderStageError,
};
use crate::port::{FirstFinderStageLifecycleAction, FirstFinderStageOutput};

use super::interface_identifiers::{
    FirstFinderDurableBootstrapPhase, FirstFinderReconcileEscalationReason,
    FirstFinderReconcileTargetKind,
};

/// Reclaimed lapsed lease record reconciled to conformant `BootstrapCompleted` or `BootstrapCheckpointRecorded` stage output (`XA-03`, `FF-03` to `FF-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderReconciledRecord {
    /// Narrowed execution idempotency key that was reclaimed and reconciled.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Prior lapsed [`FencingToken`] superseded by reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Monotonically advanced authoritative [`FencingToken`] granted for reconciliation.
    pub reclaimed_fencing_token: FencingToken,
    /// Store clock Unix timestamp in milliseconds at reclamation lease grant.
    pub granted_at_unix_millis: u64,
    /// Reclaimed lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Conformant `BootstrapCompleted` or `BootstrapCheckpointRecorded` stage output (never `ForegroundCasServed`).
    pub stage_output: FirstFinderStageOutput,
}

/// Terminal replay summary for a stage record that already settled its output products without re-invoking effects (`XA-03`, `FF-03`, `FF-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderSettledOutputsSummary {
    /// Narrowed execution idempotency key of the already-settled stage.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Authoritative [`FencingToken`] under which the stage settled.
    pub settled_fencing_token: FencingToken,
    /// Settlement Unix timestamp in milliseconds recorded in the durable outcome record.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Per-slot claim statuses ordered by strictly ascending `declaration.slot_index` with zero repeated entries.
    pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>,
}

/// Terminal replay summary for a stage record that already settled as a data-only observed outside-service failure carrying zero stored errors (`XA-03`, `FF-05`, `FF-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderSettledFailureSummary {
    /// Narrowed execution idempotency key of the settled observed failure.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Strictly data-only [`ObservedSettlementOutcome`] without any stored error object or error code.
    pub observed_outcome: ObservedSettlementOutcome,
}

/// Closed uniquely owned escalation cause preserving triggering family or store errors intact for typed downcasting (`XA-03`).
#[derive(PartialEq, Eq)]
pub enum FirstFinderReconcileEscalationCause {
    /// Triggering `IFirstFinderStagePort` family error preserved unchanged for reference downcasting.
    StageError(Box<FirstFinderStageError>),
    /// Triggering `idempotency-store-port` family error preserved unchanged for reference downcasting.
    StoreError(Box<IdempotencyStoreError>),
    /// Local reconciliation protocol-invariant violation where no downstream error was returned.
    ProtocolInvariant(FirstFinderReconcileEscalationReason),
}

/// Copyable, secret-free escalation descriptor summarizing an unresolvable record for completers and telemetry (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderUnresolvableSummary {
    /// Stage or corrupt saga-run [`StageIdempotencyKey`] requiring operator escalation.
    pub stage_key: StageIdempotencyKey,
    /// Prior lapsed [`FencingToken`] observed during scan or reclamation, when available.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Reclaimed [`FencingToken`] issued prior to stage invocation, when reclamation succeeded.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Closed classification of why automatic reconciliation could not resolve the record.
    pub escalation_reason: FirstFinderReconcileEscalationReason,
    /// Observed concrete-independent stage error disposition, when triggered by `IFirstFinderStagePort`.
    pub observed_stage_disposition: Option<FirstFinderStageDisposition>,
    /// Observed `XA-04` failed capability identifier, when available.
    pub observed_failed_capability: Option<FirstFinderFailedCapability>,
    /// Closed `XA-04` safe recovery guidance for operator escalation.
    pub recommended_recovery_action: FirstFinderRecoveryAction,
    /// Observed concrete-independent store error disposition, when triggered by `idempotency-store-port`.
    pub observed_store_disposition: Option<IdempotencyStoreDisposition>,
    /// Observed closed store refusal kind, when triggered by a protocol-level store refusal.
    pub observed_store_refusal_kind: Option<IdempotencyStoreRefusalKind>,
}

/// Uniquely owned unresolvable reconciliation record pairing a copyable secret-free [`FirstFinderUnresolvableSummary`] with its preserved [`FirstFinderReconcileEscalationCause`] (`XA-03`).
#[derive(Debug, PartialEq, Eq)]
pub struct FirstFinderUnresolvableRecord {
    /// Copyable secret-free escalation summary for completers and telemetry.
    pub summary: FirstFinderUnresolvableSummary,
    /// Uniquely owned underlying stage error, store error, or protocol-invariant cause.
    pub cause: FirstFinderReconcileEscalationCause,
}

/// Closed per-record outcome produced by `reconcile_first_finder_stage` (`XA-03`, `FF-03` to `FF-07`).
#[derive(Debug, PartialEq, Eq)]
pub enum FirstFinderReconcileRecordOutcome {
    /// Lapsed lease was reclaimed and `IFirstFinderStagePort::invoke` returned conformant output.
    Reconciled(Box<FirstFinderReconciledRecord>),
    /// Stage already settled with data-only output products without re-invoking effects.
    AlreadySettledOutputs(Box<FirstFinderSettledOutputsSummary>),
    /// Stage already settled with a data-only observed outside-service failure without re-invoking effects.
    AlreadySettledObservedFailure(Box<FirstFinderSettledFailureSummary>),
    /// Stage currently holds an active unexpired fencing-token lease and was skipped without escalation.
    SkippedLiveLeaseConflict {
        /// Narrowed execution idempotency key with an active live lease.
        stage_key: ExecutionStageIdempotencyKey,
        /// Authoritative active [`FencingToken`] held by the live lease owner.
        active_fencing_token: FencingToken,
    },
    /// Targeted stage record was absent or purged and skipped without escalation.
    SkippedRecordAbsent {
        /// Narrowed execution idempotency key absent from durable storage.
        stage_key: ExecutionStageIdempotencyKey,
    },
    /// Scanned record belonged to an execution scope disallowed for this pass's lifecycle action.
    SkippedScopeMismatch {
        /// Narrowed execution idempotency key skipped for its matching reconciliation pass.
        stage_key: ExecutionStageIdempotencyKey,
        /// Execution idempotency scope carried by `stage_key`.
        scope_kind: ExecutionIdempotencyScopeKind,
        /// Active pass lifecycle action that did not admit `scope_kind`.
        lifecycle_action: FirstFinderStageLifecycleAction,
    },
    /// Record could not be resolved automatically and is surfaced for completer operator escalation.
    UnresolvableForEscalation(Box<FirstFinderUnresolvableRecord>),
}

/// Direct report returned on `Ok` by `reconcile_first_finder_stage` summarizing every processed record and optional pagination cursor (`XA-03`, `FF-03` to `FF-07`).
#[derive(Debug, PartialEq, Eq)]
pub struct FirstFinderStageReconcileReport {
    /// Selected First Finder stage member identifier that ran the pass.
    pub member_identifier: FirstFinderStageIdentifier,
    /// Target asynchronous durable bootstrap phase reconciled by the pass.
    pub target_phase: FirstFinderDurableBootstrapPhase,
    /// Lifecycle action executed by the pass (`Execute`, `FinalizeProvisional`, or `CompensateProvisional`).
    pub lifecycle_action: FirstFinderStageLifecycleAction,
    /// Whether the pass ran as `ScanBatch` or `TargetKey`.
    pub target_kind: FirstFinderReconcileTargetKind,
    /// Store clock observation timestamp in Unix milliseconds returned by `ListLapsedRecords`, or `None` on `TargetKey`.
    pub observed_at_unix_millis: Option<u64>,
    /// Per-record reconciliation outcomes in encounter order.
    pub records: Vec<FirstFinderReconcileRecordOutcome>,
    /// Final pagination cursor returned by `ListLapsedRecords` when more lapsed records remain, or `None`.
    pub next_cursor: Option<StageIdempotencyKey>,
}
