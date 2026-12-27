//! Public bounds, closed-set identifiers, internal completer error, named aliases, pass configuration, sweep/direct targets, and re-exports for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, MAX_SCAN_BATCH_RECORDS,
};
use idempotency_store_port::port::LapsedRecordFilter;
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalationCompatibilityStatus, EscalationProtocolProfile,
    MAX_COMPENSATION_TRAIL_STEPS, OperatorEscalationIdentifier, OperatorRecoveryAction,
    ProtocolEscalationAnchor,
};

use crate::error::OrchestratorError;
use crate::saga_runner::{
    ReconcileLapsedSagaInput, SagaClockConfig, SagaDrainDeadline, SagaRunnerParams,
};

pub use super::interface_deps::{
    CompleterDeps, EmptyIrreversibleFamilyReconcileDepsParams, IrreversibleFamilyReconcileDeps,
    StageReconcileInvocation, StageReconcileOutput,
};
pub use super::interface_outcomes::{
    CompleterEscalationFailureRecord, CompleterEscalationRecord, CompleterPassReport,
    CompleterRecordEntry, CompleterRecordOutcome, CompleterUnresolvableCause,
    StageBatchEscalationDispatch, StageBatchEscalationRecord,
};

/// Inclusive minimum `ListLapsedRecords` page size (`1_u16`), refusing zero-record no-op passes.
pub const MIN_COMPLETER_SCAN_BATCH_RECORDS: u16 = 1_u16;

/// Inclusive maximum `ListLapsedRecords` page size (`1_024_u16`, matching [`MAX_SCAN_BATCH_RECORDS`]).
pub const MAX_COMPLETER_SCAN_BATCH_RECORDS: u16 = MAX_SCAN_BATCH_RECORDS;

/// Maximum number of compensation steps carried in an operator-escalation trail (`32`, matching [`MAX_COMPENSATION_TRAIL_STEPS`]).
pub const MAX_COMPLETER_COMPENSATION_STEPS: usize = MAX_COMPENSATION_TRAIL_STEPS;

/// Child-key derivation label prefix combined with capability and fencing-sequence segments for idempotent operator escalation.
pub const COMPLETER_ESCALATION_CHILD_LABEL_PREFIX: &str =
    "plan_orchestrator.completer.escalation.v1";

/// Closed identifier enumerating all `18` irreversible family-port reconcilers driven by [`super::reconcile_lapsed_leases`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-CLOSED-SET-ORDER-AND-PROJECTIONS
/// // Contract: CompleterIrreversibleFamilyIdentifier::ALL is strictly ascending in Ord and projects all 18 families to canonical spellings, OrchestratorFamilyIdentifier, EscalatedCapabilityKind, DegradedDependencyKind, and safe OperatorRecoveryAction.
/// // Arrange: CompleterIrreversibleFamilyIdentifier::ALL.
/// // Act: check strict ascending Ord order and project Cas and Submission.
/// // Assert: ALL has 18 strictly ascending variants and projections match their closed targets.
/// use operator_escalation_port::declaration::{
///     DegradedDependencyKind, EscalatedCapabilityKind, OperatorRecoveryAction,
/// };
/// use plan_orchestrator::completer::CompleterIrreversibleFamilyIdentifier;
/// use plan_orchestrator::error::OrchestratorFamilyIdentifier;
///
/// // Arrange
/// let all = CompleterIrreversibleFamilyIdentifier::ALL;
///
/// // Act
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let cas = CompleterIrreversibleFamilyIdentifier::Cas;
/// let sub = CompleterIrreversibleFamilyIdentifier::Submission;
///
/// // Assert
/// assert_eq!(all.len(), 18);
/// assert!(strictly_ascending);
/// assert_eq!(cas.name(), "cas");
/// assert_eq!(cas.orchestrator_family(), OrchestratorFamilyIdentifier::Cas);
/// assert_eq!(cas.escalated_capability(), EscalatedCapabilityKind::ContentAddressedCas);
/// assert_eq!(cas.default_degraded_dependency(), DegradedDependencyKind::LocalFilesystem);
/// assert_eq!(cas.default_recovery_action(), OperatorRecoveryAction::InspectStoreRootPermissions);
/// assert_eq!(sub.name(), "submission");
/// assert_eq!(sub.orchestrator_family(), OrchestratorFamilyIdentifier::Submission);
/// assert_eq!(sub.escalated_capability(), EscalatedCapabilityKind::IntentSubmission);
/// assert_eq!(sub.default_degraded_dependency(), DegradedDependencyKind::SponsoredRelayer);
/// assert_eq!(
///     sub.default_recovery_action(),
///     OperatorRecoveryAction::ReconcilePendingChainSettlement
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompleterIrreversibleFamilyIdentifier {
    /// `cas-port` (`"cas"`).
    Cas,
    /// `claim-stage-port` (`"claim_stage"`).
    ClaimStage,
    /// `credential-store-port` (`"credential_store"`).
    CredentialStore,
    /// `custody-port` (`"custody"`).
    Custody,
    /// `delivery-stage-port` (`"delivery_stage"`).
    DeliveryStage,
    /// `filesystem-port` (`"filesystem"`).
    Filesystem,
    /// `firewall-port` (`"firewall"`).
    Firewall,
    /// `first-finder-stage-port` (`"first_finder_stage"`).
    FirstFinderStage,
    /// `identity-stage-port` (`"identity_stage"`).
    IdentityStage,
    /// `install-stage-port` (`"install_stage"`).
    InstallStage,
    /// `lifecycle-port` (`"lifecycle"`).
    Lifecycle,
    /// `operator-escalation-port` (`"operator_escalation"`).
    OperatorEscalation,
    /// `payment-port` (`"payment"`).
    Payment,
    /// `publish-stage-port` (`"publish_stage"`).
    PublishStage,
    /// `redirect-port` (`"redirect"`).
    Redirect,
    /// `resolution-stage-port` (`"resolution_stage"`).
    ResolutionStage,
    /// `seed-host-port` (`"seed_host"`).
    SeedHost,
    /// `submission-port` (`"submission"`).
    Submission,
}

/// Closed pass-target classification projected from [`CompleterPassTarget::kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompleterPassTargetKind {
    /// Bounded `ListLapsedRecords` sweep over `IdempotencyRecordTableKind::SagaRuns` (`"saga_runs_batch"`).
    SagaRunsBatch,
    /// Bounded `ListLapsedRecords` sweep over `IdempotencyRecordTableKind::StageLeasesAndOutcomes` (`"stage_leases_batch"`).
    StageLeasesBatch,
    /// Direct single-invocation dispatch to one irreversible family reconciler (`"direct_stage_reconcile"`).
    DirectStageReconcile,
}

/// Closed per-record outcome classification projected from [`CompleterRecordOutcome::kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompleterRecordOutcomeKind {
    /// Lapsed saga run converged via `run_saga(ReconcileLapsed)` (`"saga_converged"`).
    SagaConverged,
    /// Lapsed stage lease settled via its irreversible family reconciler (`"stage_reconciled"`).
    StageReconciled,
    /// Batch stage reconciler completed with one or more escalated entries (`"stage_batch_with_escalations"`).
    StageBatchWithEscalations,
    /// Already-escalated saga run with `AlertDispatched` skipped without duplicating alerts (`"already_escalated_dispatched"`).
    AlreadyEscalatedDispatched,
    /// Live worker lease or pending external state deferred without escalation (`"deferred_live_lease"`).
    DeferredLiveLease,
    /// Absent or purged durable record skipped (`"skipped_absent"`).
    SkippedAbsent,
    /// Unvisited record abandoned at monotonic `drain_deadline` without renewing leases (`"deferred_drain_deadline"`).
    DeferredDrainDeadline,
    /// Unresolvable record escalated to the operator (`"escalated_to_operator"`).
    EscalatedToOperator,
    /// Escalating an unresolvable record failed (`"escalation_dispatch_failed"`).
    EscalationDispatchFailed,
}

/// Closed completer-originated failure classification carried on [`CompleterInternalError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompleterInternalFailureKind {
    /// `params.completer_run_key` carried a scope other than `IdempotencyScopeKind::SagaRun` (`"invalid_run_key_scope"`).
    InvalidRunKeyScope,
    /// `params.scan_batch_limit` lay outside `MIN_COMPLETER_SCAN_BATCH_RECORDS..=MAX_COMPLETER_SCAN_BATCH_RECORDS` (`"scan_batch_limit_out_of_bounds"`).
    ScanBatchLimitOutOfBounds,
    /// `params.escalation_config` violated attempt bounds or protocol-profile anchor parity (`"invalid_escalation_config"`).
    InvalidEscalationConfig,
    /// `SagaRunsBatch` target lacked `deps.saga_runner` (`"missing_saga_runner_deps"`).
    MissingSagaRunnerDeps,
    /// Target stage family collaborator slot in `deps.stage_reconcilers` was `None` (`"missing_stage_reconciler_deps"`).
    MissingStageReconcilerDeps,
    /// Unsettled scanned `SagaRun` lacked a matching entry in `sweep.saga_bindings` (`"missing_saga_binding"`).
    MissingSagaBinding,
    /// Scanned `StageLease` lacked a matching entry in `sweep.stage_bindings` (`"missing_stage_binding"`).
    MissingStageBinding,
    /// `read_clock` emitted a `ClockTimestampProduct` failing `decode_receipt` (`"clock_timestamp_decode"`).
    ClockTimestampDecode,
    /// `call_idempotency_store` returned an `IdempotencyStoreOutput` arm other than `LapsedRecordsListed` (`"unexpected_store_output"`).
    UnexpectedStoreOutput,
    /// `LapsedRecordsListed::table_kind` disagreed with the requested durable table (`"store_table_mismatch"`).
    StoreTableMismatch,
    /// `LapsedRecordsListed::entries.len()` exceeded `params.scan_batch_limit` (`"store_batch_limit_exceeded"`).
    StoreBatchLimitExceeded,
    /// `LapsedRecordsListed::entries` contained a `LapsedRecordEntry` variant belonging to the wrong table (`"unexpected_table_entry"`).
    UnexpectedTableEntry,
}

/// Closed escalation-dispatch failure stage attributed on [`CompleterEscalationFailureRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompleterEscalationFailureStage {
    /// Deriving the deterministic escalation child `StageIdempotencyKey` failed (`"key_derivation"`).
    KeyDerivation,
    /// Constructing `OperatorEscalationAlertProduct::try_new` failed (`"alert_construction"`).
    AlertConstruction,
    /// Invoking `call_operator_escalation` failed (`"operator_escalation_call"`).
    OperatorEscalationCall,
    /// Checkpointing `SagaOperatorAlertState::AlertDispatched` via `call_idempotency_store` failed (`"saga_alert_checkpoint"`).
    SagaAlertCheckpoint,
}

/// Secret-free uniquely owned completer-originated error boxed unchanged into [`OrchestratorError`] or [`CompleterUnresolvableCause::OpaqueError`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, RO-05@v2, BRANCH-INTERNAL-ERROR-DISPLAY-AND-SOURCE
/// // Contract: CompleterInternalError formats secret-free kind/target/family/key diagnostics via Display and returns None from std::error::Error::source.
/// // Arrange: a CompleterInternalError for MissingStageReconcilerDeps on DirectStageReconcile for Cas.
/// // Act: format via Display and inspect std::error::Error::source().
/// // Assert: Display contains canonical snake-case spellings and source() returns None.
/// use std::error::Error;
/// use plan_orchestrator::completer::{
///     CompleterInternalError, CompleterInternalFailureKind,
///     CompleterIrreversibleFamilyIdentifier, CompleterPassTargetKind,
/// };
///
/// // Arrange
/// let err = CompleterInternalError {
///     kind: CompleterInternalFailureKind::MissingStageReconcilerDeps,
///     target_kind: CompleterPassTargetKind::DirectStageReconcile,
///     family: Some(CompleterIrreversibleFamilyIdentifier::Cas),
///     record_key: None,
/// };
///
/// // Act
/// let rendered = err.to_string();
/// let source = err.source();
///
/// // Assert
/// assert!(rendered.contains("missing_stage_reconciler_deps"));
/// assert!(rendered.contains("direct_stage_reconcile"));
/// assert!(rendered.contains("cas"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleterInternalError {
    /// Closed completer-originated failure classification.
    pub kind: CompleterInternalFailureKind,
    /// Pass target kind active when the failure occurred.
    pub target_kind: CompleterPassTargetKind,
    /// Optional irreversible family identifier associated with the failure.
    pub family: Option<CompleterIrreversibleFamilyIdentifier>,
    /// Optional durable record key associated with the failure.
    pub record_key: Option<StageIdempotencyKey>,
}

/// Ordered map from `SagaRun` [`StageIdempotencyKey`] to move-only [`LapsedSagaReconcileBinding`].
pub type LapsedSagaBindingMap<'a> = BTreeMap<StageIdempotencyKey, LapsedSagaReconcileBinding<'a>>;

/// Ordered map from stage [`StageIdempotencyKey`] to move-only [`LapsedStageReconcileBinding`].
pub type LapsedStageBindingMap = BTreeMap<StageIdempotencyKey, LapsedStageReconcileBinding>;

/// Direct two-arm return type for [`super::reconcile_lapsed_leases`].
pub type CompleterPassReturn = Result<CompleterPassReport, OrchestratorError>;

/// Heap-allocated sendable future returned by [`super::reconcile_lapsed_leases`].
pub type CompleterPassFuture<'a> = Pin<Box<dyn Future<Output = CompleterPassReturn> + Send + 'a>>;

/// Named four-slot standalone function-pointer signature implemented by [`super::reconcile_lapsed_leases`].
pub type ReconcileLapsedLeasesFn = for<'a> fn(
    &'a CompleterDeps<'a>,
    CompleterParams,
    CompleterPayload<'a>,
) -> CompleterPassFuture<'a>;

/// Operator-escalation alert construction configuration validated during preflight (`XA-04`, `RO-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleterEscalationConfig {
    /// Selected `operator-escalation-port` member identifier.
    pub identifier: OperatorEscalationIdentifier,
    /// Protocol-anchor profile (`HostOnly`, `BaseEvm`, or `ChainPq`).
    pub protocol_profile: EscalationProtocolProfile,
    /// Active compatibility decision surfaced on escalation alerts.
    pub compatibility_status: EscalationCompatibilityStatus,
    /// Reconciliation/compensation attempt counter (`MIN_ESCALATION_ATTEMPT_COUNT..=MAX_ESCALATION_ATTEMPT_COUNT`).
    pub attempt_count: u32,
    /// Optional protocol anchor (`None` on `HostOnly`; `Some` on `BaseEvm` and `ChainPq`).
    pub protocol_anchor: Option<ProtocolEscalationAnchor>,
}

/// Fixed pass parameters for [`super::reconcile_lapsed_leases`] (`XA-03`, `XA-04`, `RO-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleterParams {
    /// Run-level `SagaRun` idempotency key for this completer pass.
    pub completer_run_key: StageIdempotencyKey,
    /// `clock-port` selection and wall-clock / monotonic authority scopes.
    pub clock_config: SagaClockConfig,
    /// Selected durable `idempotency-store-port` member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority `idempotency-store-port` plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Additive settlement-outcome record version recorded on saga alert checkpoints.
    pub saga_record_version: SettlementOutcomeRecordVersion,
    /// Operator-escalation alert configuration validated ahead of pass execution.
    pub escalation_config: CompleterEscalationConfig,
    /// Optional monotonic shutdown drain deadline honored without renewing unsettled leases.
    pub drain_deadline: Option<SagaDrainDeadline>,
    /// Bounded `ListLapsedRecords` page limit (`MIN_COMPLETER_SCAN_BATCH_RECORDS..=MAX_COMPLETER_SCAN_BATCH_RECORDS`).
    pub scan_batch_limit: u16,
}

/// Move-only reconciliation binding for one lapsed `SagaRun` discovered during [`CompleterPassTarget::SagaRunsBatch`].
pub struct LapsedSagaReconcileBinding<'a> {
    /// Runner parameters passed to `run_saga` under `SagaExecutionMode::ReconcileLapsed`.
    pub runner_params: SagaRunnerParams<'a>,
    /// Move-only compensation and finalizer invocations for `run_saga`.
    pub reconcile_input: ReconcileLapsedSagaInput<'a>,
    /// Optional degraded external dependency override for operator escalation.
    pub degraded_dependency_override: Option<DegradedDependencyKind>,
    /// Optional safe non-bypass recovery action override for operator escalation.
    pub recovery_action_override: Option<OperatorRecoveryAction>,
}

/// Move-only reconciliation binding for one lapsed `StageLease` discovered during [`CompleterPassTarget::StageLeasesBatch`].
pub struct LapsedStageReconcileBinding {
    /// Move-only irreversible family reconciler invocation.
    pub invocation: StageReconcileInvocation,
    /// Optional degraded external dependency override for operator escalation.
    pub degraded_dependency_override: Option<DegradedDependencyKind>,
    /// Optional safe non-bypass recovery action override for operator escalation.
    pub recovery_action_override: Option<OperatorRecoveryAction>,
}

/// Move-only sweep input for [`CompleterPassTarget::SagaRunsBatch`].
#[derive(Debug)]
pub struct SagaRunsSweepInput<'a> {
    /// Optional exclusive lower-bound pagination cursor for `ListLapsedRecords`.
    pub resume_after_key: Option<StageIdempotencyKey>,
    /// Optional closed-descriptor filter constraining `ListLapsedRecords`.
    pub filter: Option<LapsedRecordFilter>,
    /// Ordered map of move-only bindings keyed by `SagaRun` [`StageIdempotencyKey`].
    pub saga_bindings: LapsedSagaBindingMap<'a>,
}

/// Move-only sweep input for [`CompleterPassTarget::StageLeasesBatch`].
#[derive(Debug)]
pub struct StageLeasesSweepInput {
    /// Optional exclusive lower-bound pagination cursor for `ListLapsedRecords`.
    pub resume_after_key: Option<StageIdempotencyKey>,
    /// Optional closed-descriptor filter constraining `ListLapsedRecords`.
    pub filter: Option<LapsedRecordFilter>,
    /// Ordered map of move-only bindings keyed by stage [`StageIdempotencyKey`].
    pub stage_bindings: LapsedStageBindingMap,
}

/// Move-only direct stage reconciliation input for [`CompleterPassTarget::DirectStageReconcile`].
#[derive(Debug)]
pub struct DirectStageReconcileInput {
    /// Move-only irreversible family reconciler invocation.
    pub invocation: StageReconcileInvocation,
    /// Fallback stage key used when `invocation.target_stage_key()` is `None` (batch-mode reconcilers).
    pub fallback_stage_key: StageIdempotencyKey,
    /// Fallback fencing token used when escalating a direct failure lacking a store-scan summary.
    pub fallback_fencing_token: FencingToken,
    /// Fallback input fingerprint used when escalating a direct failure lacking a store-scan summary.
    pub fallback_input_fingerprint: InputFingerprint,
    /// Optional degraded external dependency override for operator escalation.
    pub degraded_dependency_override: Option<DegradedDependencyKind>,
    /// Optional safe non-bypass recovery action override for operator escalation.
    pub recovery_action_override: Option<OperatorRecoveryAction>,
}

/// Closed move-only pass target selecting saga-runs sweep, stage-leases sweep, or direct stage reconciliation.
#[derive(Debug)]
pub enum CompleterPassTarget<'a> {
    /// Scan and reconcile a bounded page of lapsed `SagaRuns` records.
    SagaRunsBatch(Box<SagaRunsSweepInput<'a>>),
    /// Scan and reconcile a bounded page of lapsed `StageLeasesAndOutcomes` records.
    StageLeasesBatch(Box<StageLeasesSweepInput>),
    /// Invoke one irreversible family stage reconciler directly without scanning `ListLapsedRecords`.
    DirectStageReconcile(Box<DirectStageReconcileInput>),
}

/// Move-only payload slot for [`super::reconcile_lapsed_leases`].
#[derive(Debug)]
pub struct CompleterPayload<'a> {
    /// Pass target (`SagaRunsBatch`, `StageLeasesBatch`, or `DirectStageReconcile`).
    pub target: CompleterPassTarget<'a>,
}
