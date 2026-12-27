//! Public bounds, closed-set identifiers, internal runner error, named signature aliases, configuration records, execution modes, and output surface for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use at_rest_cipher_port::declaration::{
    AtRestCipherIdentifier, AtRestCipherPlanParams, AtRestContextFormDescriptor,
    AtRestErasureReceiptProduct,
};
use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, MAX_SAGA_STAGE_PROGRESS_ENTRIES,
    SagaRunProgressRecord,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::error::{OrchestratorError, OrchestratorFamilyIdentifier, SlotName, StageId};
use crate::fold::{FoldedPlan, MAX_CUSTODY_SLOTS_PER_STAGE, MAX_FOLD_STAGES};
use crate::plan_intake::PlanName;

use super::interface_deps::SagaRunnerDeps;
use super::interface_io::{StageCallInvocation, StageCallOutput};

/// Maximum number of admitted stages executed flatly by [`super::run_saga`] (`128`, matching [`MAX_FOLD_STAGES`]).
pub const MAX_SAGA_STAGES: usize = MAX_FOLD_STAGES;

/// Maximum number of provisionally committed compensable stages persisted in [`SagaRunProgressRecord`] (`64`, matching [`MAX_SAGA_STAGE_PROGRESS_ENTRIES`]).
pub const MAX_SAGA_COMPENSABLE_STAGES: usize = MAX_SAGA_STAGE_PROGRESS_ENTRIES;

/// Maximum number of queued single-use inputs per stage (`64`, matching [`MAX_CUSTODY_SLOTS_PER_STAGE`]).
pub const MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE: usize = MAX_CUSTODY_SLOTS_PER_STAGE;

/// Closed execution-phase identifier attributing runner-originated failures across [`SagaRunnerInternalError`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, SI-10, BRANCH-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: SagaExecutionPhase::ALL is strictly ascending in Ord and maps every variant to its canonical snake-case spelling.
/// // Arrange: SagaExecutionPhase::ALL.
/// // Act: check adjacent Ord pairs and collect name() across all 6 variants.
/// // Assert: every adjacent pair is strictly ascending and names match the canonical spellings.
/// use plan_orchestrator::saga_runner::SagaExecutionPhase;
///
/// // Arrange
/// let all = SagaExecutionPhase::ALL;
///
/// // Act
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let names: Vec<&'static str> = all.iter().map(|phase| phase.name()).collect();
///
/// // Assert
/// assert!(strictly_ascending);
/// assert_eq!(
///     names,
///     vec![
///         "preflight",
///         "forward",
///         "drain_abandoned",
///         "compensation",
///         "finalization",
///         "lapsed_reconciliation",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SagaExecutionPhase {
    /// Pre-effect validation and initial custody setup (`"preflight"`).
    Preflight,
    /// Flat topological forward stage dispatch (`"forward"`).
    Forward,
    /// Drain-deadline abandonment without lease renewal (`"drain_abandoned"`).
    DrainAbandoned,
    /// Reverse-topological compensation over provisionally committed stages (`"compensation"`).
    Compensation,
    /// Forward-topological finalization after all refusal-capable stages succeeded (`"finalization"`).
    Finalization,
    /// Lapsed-saga reclamation and convergence (`"lapsed_reconciliation"`).
    LapsedReconciliation,
}

/// Closed execution-mode kind projected from [`SagaExecutionMode::kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SagaExecutionModeKind {
    /// Fresh topological saga execution (`"fresh"`).
    Fresh,
    /// Lapsed unsettled saga reclamation and reconciliation (`"reconcile_lapsed"`).
    ReconcileLapsed,
}

/// Closed completion status reported on [`SagaRunOutput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SagaCompletionStatus {
    /// Fresh saga completed every forward stage and wired finalizer (`"finished"`).
    Finished,
    /// Lapsed saga converged to `Completed` (`"converged_completed"`).
    ConvergedCompleted,
    /// Lapsed saga converged cleanly to `CompensatedAborted` (`"converged_compensated"`).
    ConvergedCompensated,
}

/// Closed runner-originated failure classification carried on [`SagaRunnerInternalError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SagaInternalFailureKind {
    /// Target stage's family collaborator handle was `None` in [`SagaRunnerDeps`] (`"missing_family_call_deps"`).
    MissingFamilyCallDeps,
    /// Forward stage invocation was absent or disagreed with folded stage family (`"missing_stage_invocation"`).
    MissingStageInvocation,
    /// Wired compensation invocation was absent or disagreed with folded stage family (`"missing_compensation_invocation"`).
    MissingCompensationInvocation,
    /// Wired finalizer invocation was absent or disagreed with folded stage family (`"missing_finalizer_invocation"`).
    MissingFinalizerInvocation,
    /// Run idempotency key carried a scope other than `IdempotencyScopeKind::SagaRun` (`"invalid_run_key_scope"`).
    InvalidRunKeyScope,
    /// Compensable plan or lapsed reconciliation lacked `idempotency_store` or `saga_custody` (`"missing_saga_custody_config"`).
    MissingSagaCustodyConfig,
    /// In-flight single-use encryption lacked `at_rest_cipher` or `at_rest_custody` (`"missing_at_rest_cipher_config"`).
    MissingAtRestCipherConfig,
    /// Folded plan's compensable stage count exceeded [`MAX_SAGA_COMPENSABLE_STAGES`] (`"compensable_stage_limit_exceeded"`).
    CompensableStageLimitExceeded,
    /// Queued single-use input count exceeded per-stage or run-wide ceiling (`"queued_single_use_limit_exceeded"`).
    QueuedSingleUseLimitExceeded,
    /// Monotonic drain deadline elapsed before dispatch or next saga step (`"drain_deadline_elapsed"`).
    DrainDeadlineElapsed,
    /// Emitted `ClockTimestampProduct` failed `decode_receipt` (`"clock_timestamp_decode"`).
    ClockTimestampDecode,
    /// Constructing a `SagaRunProgressRecord` or entry failed (`"saga_progress_record_build"`).
    SagaProgressRecordBuild,
    /// Reclaimed lapsed saga record was already `EscalatedUnresolvable` (`"already_escalated_unresolvable"`).
    AlreadyEscalatedUnresolvable,
}

/// Secret-free uniquely owned runner-originated error boxed unchanged into [`OrchestratorError`] or [`crate::error::CompensationStageFailure`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, SI-10, BRANCH-INTERNAL-ERROR-DISPLAY-AND-SOURCE
/// // Contract: SagaRunnerInternalError formats secret-free kind/phase/stage/family diagnostics via Display and returns None from std::error::Error::source.
/// // Arrange: a SagaRunnerInternalError attributing DrainDeadlineElapsed in DrainAbandoned phase with no stage or family.
/// // Act: format via Display and inspect std::error::Error::source().
/// // Assert: Display contains both canonical snake-case names and source() returns None.
/// use std::error::Error;
/// use plan_orchestrator::saga_runner::{
///     SagaExecutionPhase, SagaInternalFailureKind, SagaRunnerInternalError,
/// };
///
/// // Arrange
/// let err = SagaRunnerInternalError {
///     kind: SagaInternalFailureKind::DrainDeadlineElapsed,
///     phase: SagaExecutionPhase::DrainAbandoned,
///     stage_id: None,
///     family: None,
/// };
///
/// // Act
/// let rendered = err.to_string();
/// let source = err.source();
///
/// // Assert
/// assert!(rendered.contains("drain_deadline_elapsed"));
/// assert!(rendered.contains("drain_abandoned"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaRunnerInternalError {
    /// Closed runner-originated failure classification.
    pub kind: SagaInternalFailureKind,
    /// Saga execution phase where the failure occurred.
    pub phase: SagaExecutionPhase,
    /// Optional workflow stage identifier associated with the failure.
    pub stage_id: Option<StageId>,
    /// Optional upstream family port identifier associated with the failure.
    pub family: Option<OrchestratorFamilyIdentifier>,
}

/// Ordered map from workflow [`StageId`] to move-only [`StageCallInvocation`].
pub type StageInvocationMap<'a> = BTreeMap<StageId, StageCallInvocation<'a>>;

/// Ordered map from workflow [`StageId`] to move-only [`StageCallOutput`].
pub type StageOutputMap = BTreeMap<StageId, StageCallOutput>;

/// Ordered map from workflow [`StageId`] to deterministic slot-ordered [`QueuedSingleUseInput`] lists.
pub type QueuedSingleUseInputMap = BTreeMap<StageId, Vec<QueuedSingleUseInput>>;

/// Direct two-arm return type for [`super::run_saga`].
pub type SagaRunnerReturn = Result<SagaRunOutput, OrchestratorError>;

/// Heap-allocated sendable future returned by [`super::run_saga`].
pub type SagaRunnerFuture<'a> = Pin<Box<dyn Future<Output = SagaRunnerReturn> + Send + 'a>>;

/// Named four-slot standalone function-pointer signature implemented by [`super::run_saga`].
pub type RunSagaFn = for<'a> fn(
    &'a SagaRunnerDeps<'a>,
    SagaRunnerParams<'a>,
    SagaRunnerPayload<'a>,
) -> SagaRunnerFuture<'a>;

/// Fieldless parameter struct for infallible [`super::SagaFamilyCallDeps::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptySagaFamilyCallDepsParams {}

/// `clock-port` member selection and read authority scopes for [`super::run_saga`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SagaClockConfig {
    /// Selected `clock-port` member identifier.
    pub identifier: ClockIdentifier,
    /// Authority scope used for wall-clock timestamp reads.
    pub wall_clock_scope: ClockAuthorityScope,
    /// Authority scope used for monotonic drain-deadline reads.
    pub monotonic_scope: ClockAuthorityScope,
}

/// `idempotency-store-port` member selection, plan parameters, and record version for `SagaRun` checkpointing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaCustodyConfig {
    /// Selected durable idempotency-store member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Additive settlement-outcome record version recorded in `SagaRunProgressRecord`.
    pub record_version: SettlementOutcomeRecordVersion,
}

/// `at-rest-cipher-port` configuration governing in-flight single-use custody sealing and erasure (`CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaAtRestCustodyConfig {
    /// Selected at-rest cipher member identifier.
    pub cipher_identifier: AtRestCipherIdentifier,
    /// Admitted stage plan parameters for `Seal` operations.
    pub seal_plan_params: AtRestCipherPlanParams,
    /// Admitted stage plan parameters for `Erase` operations.
    pub erase_plan_params: AtRestCipherPlanParams,
    /// Authenticated associated-data context form descriptor for in-flight lease custody.
    pub context_form: AtRestContextFormDescriptor,
    /// Holder principal bound into `InFlightLeaseContextView`.
    pub holder_principal: PrincipalId,
    /// Secret-safe input fingerprint bound into `InFlightLeaseContextView`.
    pub input_fingerprint: InputFingerprint,
}

/// Monotonic drain-deadline ceiling governing graceful abandonment without lease renewal (`NF-R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SagaDrainDeadline {
    /// Monotonic millisecond deadline at or past which execution abandons without renewing leases.
    pub deadline_monotonic_millis: u64,
}

/// Borrowed plan, run key, clock, custody, and drain-deadline parameters for [`super::run_saga`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaRunnerParams<'a> {
    /// Sealed pre-construction folded plan emitted by [`crate::fold::fold_plan`].
    pub folded_plan: &'a FoldedPlan,
    /// Run-level idempotency key (must carry `IdempotencyScopeKind::SagaRun`).
    pub run_idempotency_key: StageIdempotencyKey,
    /// `clock-port` selection and read authority scopes.
    pub clock_config: SagaClockConfig,
    /// Optional durable `SagaRun` checkpoint store configuration (required for compensable plans and lapsed reconciliation).
    pub saga_custody: Option<SagaCustodyConfig>,
    /// Optional `at-rest-cipher-port` configuration (required when any queued single-use input sets `encrypt_in_flight == true`).
    pub at_rest_custody: Option<SagaAtRestCustodyConfig>,
    /// Optional monotonic drain deadline for graceful lease abandonment without renewal (`NF-R13`).
    pub drain_deadline: Option<SagaDrainDeadline>,
}

/// Move-only queued single-use input staged for a workflow stage (`XA-04@v4`, `CR-07`).
pub struct QueuedSingleUseInput {
    /// Canonical input slot name on the owning stage.
    pub slot_name: SlotName,
    /// Zero-based custody slot index used when sealing in-flight at-rest ciphertexts.
    pub custody_slot_index: u16,
    /// Whether this wrapper must be sealed via `at-rest-cipher-port` while in flight.
    pub encrypt_in_flight: bool,
    /// Move-only unconsumed [`SingleUseWrapper`].
    pub wrapper: SingleUseWrapper,
}

/// Move-only fresh saga execution input carrying forward, compensation, and finalizer stage invocations plus queued single-use inputs.
pub struct FreshSagaRunInput<'a> {
    /// Forward stage invocations keyed by [`StageId`].
    pub forward_invocations: StageInvocationMap<'a>,
    /// Wired compensation stage invocations keyed by [`StageId`].
    pub compensation_invocations: StageInvocationMap<'a>,
    /// Wired finalizer stage invocations keyed by [`StageId`].
    pub finalizer_invocations: StageInvocationMap<'a>,
    /// Per-stage queued single-use inputs eligible for move recovery on failure or drain abandonment.
    pub queued_single_use_inputs: QueuedSingleUseInputMap,
}

/// Move-only lapsed-saga reconciliation input carrying compensation and finalizer stage invocations.
pub struct ReconcileLapsedSagaInput<'a> {
    /// Wired compensation stage invocations keyed by [`StageId`].
    pub compensation_invocations: StageInvocationMap<'a>,
    /// Wired finalizer stage invocations keyed by [`StageId`].
    pub finalizer_invocations: StageInvocationMap<'a>,
}

/// Closed move-only execution mode separating fresh saga execution from lapsed-lease reconciliation.
pub enum SagaExecutionMode<'a> {
    /// Execute a fresh topological saga run.
    FreshRun(Box<FreshSagaRunInput<'a>>),
    /// Reclaim and converge a lapsed unsettled saga run.
    ReconcileLapsed(Box<ReconcileLapsedSagaInput<'a>>),
}

/// Move-only payload slot for [`super::run_saga`].
pub struct SagaRunnerPayload<'a> {
    /// Execution mode (`FreshRun` or `ReconcileLapsed`).
    pub mode: SagaExecutionMode<'a>,
}

/// Move-only success output returned by [`super::run_saga`].
pub struct SagaRunOutput {
    /// Admitted plan name propagated from [`FoldedPlan::plan_name`].
    pub plan_name: PlanName,
    /// Run-level `SagaRun` idempotency key.
    pub run_idempotency_key: StageIdempotencyKey,
    /// Closed completion status (`Finished`, `ConvergedCompleted`, or `ConvergedCompensated`).
    pub completion_status: SagaCompletionStatus,
    /// Authoritative [`FencingToken`] when durable `SagaRun` checkpointing ran.
    pub active_fencing_token: Option<FencingToken>,
    /// Final persisted [`SagaRunProgressRecord`] when durable `SagaRun` checkpointing ran.
    pub final_progress: Option<SagaRunProgressRecord>,
    /// Forward stage outputs keyed by [`StageId`].
    pub stage_outputs: StageOutputMap,
    /// Compensation stage outputs keyed by [`StageId`].
    pub compensation_outputs: StageOutputMap,
    /// Finalizer stage outputs keyed by [`StageId`].
    pub finalizer_outputs: StageOutputMap,
    /// Single-use commit receipts emitted by in-flight `at-rest-cipher-port` `Seal` calls.
    pub custody_commit_receipts: Vec<SingleUseCommitReceipt>,
    /// Deterministic erasure receipts emitted by `at-rest-cipher-port` `Erase` calls.
    pub erasure_receipts: Vec<AtRestErasureReceiptProduct>,
    /// `clock-port`-issued run start timestamp in Unix milliseconds.
    pub started_at_unix_millis: u64,
    /// `clock-port`-issued run completion timestamp in Unix milliseconds.
    pub completed_at_unix_millis: u64,
}
