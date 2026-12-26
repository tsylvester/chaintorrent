//! Public collaborator aliases, closed-set reconciliation identifiers, four-slot input structs, per-record entry outcomes, escalation reasons, and top-level [`InstallStageReconcileError`] for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
    ObservedSettlementOutcome, StageIdempotencyKey,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, ObservedSettlementOutcomeRecord,
};
use idempotency_store_port::error::{IdempotencyStoreError, RecoveredSingleUseInputs};
use idempotency_store_port::port::{LapsedRecordFilter, SettledOutputSlotClaimEntry};

use crate::acceptance::{
    InstallStageAcceptancePlanParams, InstallStageCompositionRefusal, InstallStageInputForms,
};
use crate::declaration::{
    InstallOperatingMode, InstallOperationKind, InstallStageFinalityMode, InstallStageIdentifier,
    InstallStageMemberDeclaration,
};
use crate::error::InstallStageError;
use crate::port::{IInstallStagePort, InstallStageOutput};

/// Shared dynamically dispatchable [`IInstallStagePort`] handle registered for reconciliation.
pub type SharedInstallStagePort = Arc<dyn IInstallStagePort>;

/// Deterministic ordered map keying registered install-stage members by [`InstallStageIdentifier`].
pub type InstallStageReconcileMemberMap =
    BTreeMap<InstallStageIdentifier, InstallStageReconcileRegisteredMember>;

/// Direct two-arm reconciliation return yielding [`InstallStageReconcileOutcome`] or [`InstallStageReconcileError`].
pub type InstallStageReconcileReturn =
    Result<InstallStageReconcileOutcome, InstallStageReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_install_stage`].
pub type InstallStageReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = InstallStageReconcileReturn> + Send + 'a>>;

/// Standalone reconciliation entrypoint function pointer signature implemented by [`super::reconcile_install_stage`].
pub type ReconcileInstallStageFn = for<'a> fn(
    &'a InstallStageReconcileDeps,
    InstallStageReconcileParams,
    InstallStageReconcilePayload,
) -> InstallStageReconcileFuture<'a>;

/// Closed reconciliation mode classifying single-key reconciliation versus bounded lapsed-batch scanning (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageReconcileMode {
    /// Targets one narrowed non-`SagaRun` install-stage execution key (`"single_key"`).
    SingleKey,
    /// Targets one bounded `ListLapsedRecords` page over `StageLeasesAndOutcomes` (`"lapsed_batch"`).
    LapsedBatch,
}

/// Closed per-record reconciliation disposition classifying settlement, skip, fencing barrier, retryable failure, and escalation (`XA-03`, `SI-15`, `IC-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-CLOSED-SET-ORDER, BRANCH-RECONCILE-IDENTIFIER-NAMES@v3, BRANCH-DISPOSITION-SETTLED-PREDICATE, BRANCH-DISPOSITION-ESCALATION-PREDICATE
/// // Contract: InstallStageReconcileDisposition::ALL ranks variants in strictly ascending Ord order, exposes canonical snake-case names, classifies settled variants via is_settled, and flags EscalationNeeded alone via requires_operator_escalation.
/// // Arrange: InstallStageReconcileDisposition::ReconciledOutput and InstallStageReconcileDisposition::EscalationNeeded.
/// // Act: inspect name(), is_settled(), and requires_operator_escalation() on both variants and verify ALL length.
/// // Assert: ReconciledOutput reports ("reconciled_output", true, false), EscalationNeeded reports ("escalation_needed", false, true), and ALL holds 9 ordered variants.
/// use install_stage_port::reconcile::InstallStageReconcileDisposition;
///
/// // Arrange
/// let reconciled = InstallStageReconcileDisposition::ReconciledOutput;
/// let escalated = InstallStageReconcileDisposition::EscalationNeeded;
///
/// // Act
/// let reconciled_tuple = (
///     reconciled.name(),
///     reconciled.is_settled(),
///     reconciled.requires_operator_escalation(),
/// );
/// let escalated_tuple = (
///     escalated.name(),
///     escalated.is_settled(),
///     escalated.requires_operator_escalation(),
/// );
///
/// // Assert
/// assert_eq!(reconciled_tuple, ("reconciled_output", true, false));
/// assert_eq!(escalated_tuple, ("escalation_needed", false, true));
/// assert_eq!(InstallStageReconcileDisposition::ALL.len(), 9);
/// assert!(reconciled < escalated);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageReconcileDisposition {
    /// Durable store already held a settled `OutputProducts` record (`"already_settled_output"`).
    AlreadySettledOutput,
    /// Durable store already held a settled data-only `ObservedServiceSettlement` record (`"already_settled_failure"`).
    AlreadySettledFailure,
    /// Lapsed lease was reclaimed and settled with conformant `OutputProducts` (`"reconciled_output"`).
    ReconciledOutput,
    /// Lapsed lease was reclaimed and settled with data-only `ObservedServiceSettlement` (`"reconciled_failure"`).
    ReconciledFailure,
    /// Active unexpired worker lease was respected without invoking the stage port (`"live_lease_skipped"`).
    LiveLeaseSkipped,
    /// Settlement obeyed the monotonic fencing barrier after another holder superseded or lapsed the lease (`"fencing_superseded"`).
    FencingSuperseded,
    /// No durable record existed for the targeted execution key (`"record_absent"`).
    RecordAbsent,
    /// Stage reported a pre-effect failure; record remains unsettled for retry (`"retryable_failure"`).
    RetryableFailure,
    /// Unresolvable divergence, conformance breach, or protocol error requiring operator escalation (`"escalation_needed"`).
    EscalationNeeded,
}

/// Closed emitted-output conformance failure classification rejecting non-conformant port outputs ahead of settlement (`XA-03`, `SI-06`..`SI-18`, `IC-03`, `IC-06`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageOutputConformanceFailure {
    /// Emitted `install_receipt.member_id` disagrees with `params.member_id` (`"member_identifier_mismatch"`).
    MemberIdentifierMismatch,
    /// Emitted `install_receipt.operation` or `checkpoint_ledger_receipt.operation` disagrees with admitted plan (`"operation_mismatch"`).
    OperationMismatch,
    /// Emitted entry surface, control surface, or operating mode disagrees with admitted plan (`"surface_or_mode_mismatch"`).
    SurfaceOrModeMismatch,
    /// Emitted finality mode, crash repetition, or checkpoint idempotency scope disagrees (`"finality_or_scope_mismatch"`).
    FinalityOrScopeMismatch,
    /// Emitted authoritative fencing token or envelope fencing token disagrees with reclaimed token (`"fencing_token_mismatch"`).
    FencingTokenMismatch,
    /// Emitted outcome record version disagrees with admitted plan (`"outcome_version_mismatch"`).
    OutcomeVersionMismatch,
    /// Emitted `present_slots()` differs from admitted `output_slots` keys (`"output_slot_set_mismatch"`).
    OutputSlotSetMismatch,
    /// An `OutputProducts` slot declared a custody mode other than `PublicMultiUse` (`"non_public_multi_use_output_slot"`).
    NonPublicMultiUseOutputSlot,
    /// Emitted `completed_checkpoints` exceeded bound, repeated a checkpoint, or omitted a required checkpoint (`"invalid_checkpoint_ledger"`).
    InvalidCheckpointLedger,
    /// Emitted `service_actions_applied` exceeded `MAX_SERVICE_ACTIONS_PER_RUN` (`"service_action_bound_exceeded"`).
    ServiceActionBoundExceeded,
    /// Emitted settlement envelope timestamp preceded the execution key's issue timestamp (`"settlement_precedes_key_issue"`).
    SettlementPrecedesKeyIssue,
}

/// Closed operator escalation reason classification for unresolvable reconciliation records (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageEscalationKind {
    /// Stage key collided with a divergent input fingerprint or deduplication identity (`"key_payload_mismatch"`).
    KeyPayloadMismatch,
    /// `StageLeasesAndOutcomes` scan returned a rogue `SagaRun` record (`"unexpected_saga_run_record"`).
    UnexpectedSagaRunRecord,
    /// Scanned stage record carried an execution scope outside the admitted plan and finality mode (`"execution_scope_disallowed"`).
    ExecutionScopeDisallowed,
    /// Scanned or reclaimed single-use custody slots disagreed with admitted operating mode and input forms (`"custody_form_mismatch"`).
    CustodyFormMismatch,
    /// Store returned a reclaimed fencing token not strictly greater than the lapsed token (`"non_monotonic_fencing_token"`).
    NonMonotonicFencingToken,
    /// Stage port emitted an output violating emitted-output conformance checks (`"output_conformance_rejected"`).
    OutputConformanceRejected,
    /// Stage port returned a non-retryable `ValueRefusal` (`"stage_value_refusal"`).
    StageValueRefusal,
    /// Stage port returned an unresolvable `SettledPostEffectFailure` (`"stage_post_effect_failure"`).
    StagePostEffectFailure,
    /// Stage port returned an unresolvable `AmbiguousInFlightFailure` (`"stage_ambiguous_in_flight_failure"`).
    StageAmbiguousInFlightFailure,
    /// Store returned an unexpected protocol or opaque member error during per-entry reconciliation (`"store_protocol_error"`).
    StoreProtocolError,
}

/// Constructed install-stage port member paired with its static [`InstallStageMemberDeclaration`] (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
#[derive(Clone)]
pub struct InstallStageReconcileRegisteredMember {
    /// Static member declaration admitted during composition folding.
    pub declaration: InstallStageMemberDeclaration,
    /// Shared dynamically dispatchable [`IInstallStagePort`] handle.
    pub port: SharedInstallStagePort,
}

/// Collaborator dependency bundle holding solely the `idempotency-store-port/call` deps and registered `IInstallStagePort` members invoked by [`super::reconcile_install_stage`].
#[derive(Clone, Debug)]
pub struct InstallStageReconcileDeps {
    /// Registered durable idempotency-store collaborators invoked via `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Registered install-stage port members keyed deterministically by [`InstallStageIdentifier`].
    pub install_stage_members: InstallStageReconcileMemberMap,
}

/// Admitted reconciliation parameters binding the selected member, stage acceptance params, and holder store call params (`XA-03`, `SI-15`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallStageReconcileParams {
    /// Selected closed `install-stage-port` member identifier.
    pub member_id: InstallStageIdentifier,
    /// Admitted stage plan parameters, wired inner family set, and DAG finality-ordering context.
    pub stage_acceptance_params: InstallStageAcceptancePlanParams,
    /// Holder-scoped `idempotency-store-port` member identifier and least-authority plan parameters.
    pub store_call_params: IdempotencyStoreCallParams,
}

/// Closed reconciliation target selecting either one narrowed execution key or one bounded lapsed-record batch page (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallStageReconcileTarget {
    /// Targets one narrowed non-`SagaRun` install-stage key with optional keyed-digest fingerprint verification.
    SingleKey {
        /// Narrowed non-`SagaRun` stage execution, inner-call, compensation, or finalizer key.
        execution_key: ExecutionStageIdempotencyKey,
        /// Optional expected composite input fingerprint verified by `ResumeStageByKey`.
        expected_fingerprint: Option<InputFingerprint>,
    },
    /// Targets one bounded `ListLapsedRecords` page over `StageLeasesAndOutcomes`.
    LapsedBatch {
        /// Maximum records scanned in this page (`1..=MAX_SCAN_BATCH_RECORDS`).
        batch_limit: u16,
        /// Optional exclusive cursor key resuming pagination from a prior batch.
        resume_after_key: Option<StageIdempotencyKey>,
        /// Optional closed-descriptor filter constraining scanned lapsed records.
        filter: Option<LapsedRecordFilter>,
    },
}

/// Reconciliation payload pairing caller run-key attribution, admitted stage input forms, and target key or lapsed-batch cursor (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallStageReconcilePayload {
    /// Caller's run-key attribution and `clock-port`-issued start timestamp in Unix milliseconds.
    pub execution_context: IdempotencyCallExecutionContext,
    /// Admitted stage input slot forms checked ahead of store or port calls without reading secret bytes.
    pub stage_input_forms: InstallStageInputForms,
    /// Single-key or bounded lapsed-batch reconciliation target.
    pub target: InstallStageReconcileTarget,
}

/// Per-record entry for an already-settled `OutputProducts` record replayed directly from durable store custody (`XA-03`, `SI-14`, `SI-15`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlreadySettledOutputEntry {
    /// Narrowed execution key of the settled stage record.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Replayed data-only `OutputProducts` settlement record.
    pub outcome_record: IdempotencyOutcomeRecord,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Per-slot claim availability statuses aligned with `outcome_record`.
    pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>,
}

/// Per-record entry for an already-settled data-only `ObservedServiceSettlement` record (`XA-03`, `SI-15`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlreadySettledFailureEntry {
    /// Narrowed execution key of the settled stage record.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Narrowed strictly data-only observed outside-service settlement record.
    pub observed_outcome_record: ObservedSettlementOutcomeRecord,
    /// Optional durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
}

/// Per-record entry for a lapsed lease reclaimed and settled with conformant `OutputProducts` (`XA-03`, `SI-06`..`SI-18`, `IC-03`, `IC-06`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledOutputEntry {
    /// Narrowed execution key of the reconciled stage record.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Prior lapsed fencing token superseded by reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Monotonically advanced authoritative fencing token that settled the record.
    pub authoritative_fencing_token: FencingToken,
    /// Conformant public multi-use stage output bundle emitted by `IInstallStagePort::invoke`.
    pub output: InstallStageOutput,
    /// Settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds when settled by the reconciler.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// `true` when the stage port already durably settled the record under `authoritative_fencing_token`.
    pub already_settled_by_port: bool,
}

/// Move-only per-record entry for a lapsed lease reclaimed and settled with data-only `ObservedServiceSettlement` (`XA-03`, `SI-08`, `SI-15`, `IC-07`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReconciledFailureEntry {
    /// Narrowed execution key of the reconciled stage record.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Prior lapsed fencing token superseded by reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Monotonically advanced authoritative fencing token that settled the record.
    pub authoritative_fencing_token: FencingToken,
    /// Data-only lease-fenced observed outside-service settlement outcome.
    pub observed_outcome: ObservedSettlementOutcome,
    /// Durable retention expiry deadline in Unix milliseconds when settled by the reconciler.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// `true` when the stage port already durably settled the record under `authoritative_fencing_token`.
    pub already_settled_by_port: bool,
    /// Unconsumed single-use inputs released once by move solely on `ObservedSettlementFactKind::NoEffectObserved`.
    pub released_unconsumed_inputs: RecoveredSingleUseInputs,
}

/// Per-record entry when an active unexpired worker lease was respected without executing the stage (`XA-03`, `SI-15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LiveLeaseSkippedEntry {
    /// Narrowed execution key guarded by a live lease.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Active fencing token reported by the store when available.
    pub active_fencing_token: Option<FencingToken>,
    /// Active lease expiry deadline in Unix milliseconds when reported by the store.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Per-record entry when `SettleStageOutcome` obeyed the monotonic fencing barrier (`XA-03`, `SI-15`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FencingSupersededEntry {
    /// Narrowed execution key whose settlement was superseded or lapsed.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Reclaimed fencing token held by this reconciler attempt.
    pub reclaimed_fencing_token: FencingToken,
    /// Newer active or settled fencing token reported by the store when available.
    pub superseding_fencing_token: Option<FencingToken>,
}

/// Per-record entry when no durable store record existed for the targeted key (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordAbsentEntry {
    /// Narrowed execution key absent from durable store custody.
    pub stage_key: ExecutionStageIdempotencyKey,
}

/// Move-only per-record entry for a retryable pre-effect stage failure leaving custody unsettled (`XA-03`, `SI-15`, `IC-07`).
#[derive(PartialEq, Eq)]
pub struct RetryableFailureEntry {
    /// Narrowed execution key that remains unsettled for retry after lease lapse.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Prior lapsed fencing token superseded by this attempt.
    pub previous_lapsed_token: FencingToken,
    /// Reclaimed fencing token under which the stage failed retryably.
    pub reclaimed_fencing_token: FencingToken,
    /// Unmodified concrete-independent [`InstallStageError`] preserving opaque member-source downcasting.
    pub stage_error: InstallStageError,
}

/// Move-only structured reason classifying why a reconciliation record requires operator escalation (`XA-03`, `SI-08`, `SI-14`..`SI-18`, `IC-07`).
#[derive(PartialEq, Eq)]
pub enum InstallStageEscalationReason {
    /// Key-payload fingerprint or deduplication divergence detected by store or stage.
    KeyPayloadMismatch {
        /// Divergent stage idempotency key.
        stage_key: StageIdempotencyKey,
    },
    /// Corrupted `StageLeasesAndOutcomes` scan returned a `SagaRun` record.
    UnexpectedSagaRunRecord {
        /// Unexpected `SagaRun` record key.
        record_key: StageIdempotencyKey,
    },
    /// Record carried an execution scope outside the admitted plan scope and finality mode.
    ExecutionScopeDisallowed {
        /// Disallowed execution scope on the record key.
        key_scope: ExecutionIdempotencyScopeKind,
        /// Admitted primary execution scope from the stage plan.
        plan_scope: ExecutionIdempotencyScopeKind,
        /// Admitted stage finality mode.
        finality_mode: InstallStageFinalityMode,
    },
    /// Scanned or reclaimed custody slots disagreed with the expected custody slot list.
    CustodyFormMismatch {
        /// Expected number of single-use custody slots.
        expected_slot_count: usize,
        /// Actual number of single-use custody slots observed.
        actual_slot_count: usize,
        /// Admitted install operating mode.
        operating_mode: InstallOperatingMode,
    },
    /// Store returned a reclaimed fencing token not strictly greater than the lapsed token.
    NonMonotonicFencingToken {
        /// Prior lapsed fencing token.
        previous_lapsed_token: FencingToken,
        /// Non-monotonic token returned by `ResumeStageByKey`.
        returned_token: FencingToken,
    },
    /// Emitted stage output violated a conformance check ahead of `SettleStageOutcome`.
    OutputConformanceRejected {
        /// Specific conformance check that failed.
        check: InstallStageOutputConformanceFailure,
    },
    /// Stage port returned a non-retryable `ValueRefusal` preserving opaque member-source downcasting.
    StageValueRefusal {
        /// Unmodified [`InstallStageError`] with `ValueRefusal` disposition.
        source: Box<InstallStageError>,
    },
    /// Stage port returned an unresolvable `SettledPostEffectFailure` preserving opaque member-source downcasting.
    StagePostEffectFailure {
        /// Unmodified [`InstallStageError`] with `SettledPostEffectFailure` disposition.
        source: Box<InstallStageError>,
    },
    /// Stage port returned an unresolvable `AmbiguousInFlightFailure` preserving opaque member-source downcasting.
    StageAmbiguousInFlightFailure {
        /// Unmodified [`InstallStageError`] with `AmbiguousInFlightFailure` disposition.
        source: Box<InstallStageError>,
    },
    /// Store returned an unexpected protocol or member error during `ResumeStageByKey` or `SettleStageOutcome`.
    StoreProtocolError {
        /// Store operation during which the protocol error occurred.
        operation: IdempotencyStoreOperationKind,
        /// Unmodified [`IdempotencyStoreError`] preserving opaque store member-source downcasting.
        source: Box<IdempotencyStoreError>,
    },
}

/// Move-only per-record entry surfacing an unresolvable record and its exact key for operator escalation (`XA-03`).
#[derive(PartialEq, Eq)]
pub struct EscalationNeededEntry {
    /// Exact [`StageIdempotencyKey`] (including rogue `SagaRun` keys observed during batch scans).
    pub stage_key: StageIdempotencyKey,
    /// Reclaimed fencing token when the escalation occurred after lease reclamation.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Structured typed escalation reason preserving inner family errors intact.
    pub reason: InstallStageEscalationReason,
}

/// Closed move-only per-record reconciliation outcome sum across all nine dispositions (`XA-03`, `SI-15`, `IC-07`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum InstallStageReconcileEntryOutcome {
    /// Record was already durably settled with `OutputProducts`.
    AlreadySettledOutput(Box<AlreadySettledOutputEntry>),
    /// Record was already durably settled with data-only `ObservedServiceSettlement`.
    AlreadySettledFailure(Box<AlreadySettledFailureEntry>),
    /// Lapsed lease was reclaimed and settled with conformant `OutputProducts`.
    ReconciledOutput(Box<ReconciledOutputEntry>),
    /// Lapsed lease was reclaimed and settled with data-only `ObservedServiceSettlement`.
    ReconciledFailure(Box<ReconciledFailureEntry>),
    /// Live worker lease was respected without invoking the stage port.
    LiveLeaseSkipped(LiveLeaseSkippedEntry),
    /// Settlement obeyed the monotonic fencing barrier without overwriting a newer holder.
    FencingSuperseded(FencingSupersededEntry),
    /// Targeted key was absent from durable store custody.
    RecordAbsent(RecordAbsentEntry),
    /// Stage failed retryably while leaving durable custody unsettled.
    RetryableFailure(Box<RetryableFailureEntry>),
    /// Unresolvable condition requiring operator escalation.
    EscalationNeeded(Box<EscalationNeededEntry>),
}

/// Move-only top-level reconciliation pass outcome aggregating per-record dispositions and pagination cursor (`XA-03`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct InstallStageReconcileOutcome {
    /// Selected closed `install-stage-port` member identifier.
    pub member_id: InstallStageIdentifier,
    /// Admitted installation lifecycle operation kind.
    pub operation: InstallOperationKind,
    /// Confining holder-scoped [`IdempotencyNamespace`].
    pub namespace: IdempotencyNamespace,
    /// Executed reconciliation mode (`SingleKey` or `LapsedBatch`).
    pub mode: InstallStageReconcileMode,
    /// Per-record reconciliation outcomes in processed key order.
    pub entries: Vec<InstallStageReconcileEntryOutcome>,
    /// Exclusive pagination cursor when additional lapsed records remain, or `None`.
    pub next_cursor: Option<StageIdempotencyKey>,
    /// Latest store or settlement observation timestamp in Unix milliseconds, when available.
    pub observed_at_unix_millis: Option<u64>,
}

/// Top-level pre-dispatch and batch-scan error returned by [`super::reconcile_install_stage`] (`XA-03`, `SI-06`..`SI-18`, `IC-03`, `IC-06`, `IC-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-RECONCILE-ERROR-ACCESSORS-AND-SOURCE, BRANCH-DIAGNOSTICS-SECRET-FREE
/// // Contract: InstallStageReconcileError exposes canonical snake-case kind_name, delegates std::error::Error::source on CompositionRefused, and formats secret-free Display text.
/// // Arrange: CompositionRefused(CacheOnlyForbidsOnboardingSecret) and ZeroCallTimestamp errors.
/// // Act: inspect kind_name(), composition_refusal(), Error::source(), and Display formatting.
/// // Assert: CompositionRefused exposes Some refusal and Some source with kind "composition_refused", while ZeroCallTimestamp returns None source with kind "zero_call_timestamp".
/// use std::error::Error;
/// use install_stage_port::acceptance::InstallStageCompositionRefusal;
/// use install_stage_port::reconcile::InstallStageReconcileError;
///
/// // Arrange
/// let refused = InstallStageReconcileError::CompositionRefused(Box::new(
///     InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret,
/// ));
/// let zero_ts = InstallStageReconcileError::ZeroCallTimestamp;
///
/// // Act
/// let refused_kind = refused.kind_name();
/// let has_refusal = refused.composition_refusal().is_some();
/// let has_source = refused.source().is_some();
/// let zero_kind = zero_ts.kind_name();
/// let rendered = format!("{zero_ts}");
///
/// // Assert
/// assert_eq!(refused_kind, "composition_refused");
/// assert!(has_refusal);
/// assert!(has_source);
/// assert_eq!(zero_kind, "zero_call_timestamp");
/// assert!(zero_ts.source().is_none());
/// assert!(rendered.contains("zero_call_timestamp"));
/// ```
#[derive(PartialEq, Eq)]
pub enum InstallStageReconcileError {
    /// Requested `member_id` is absent from `deps.install_stage_members`.
    UnselectedMember {
        /// Unselected `install-stage-port` member identifier.
        member_id: InstallStageIdentifier,
    },
    /// Registered member's static declaration disagrees with `params.member_id`.
    DeclarationMemberMismatch {
        /// Expected member identifier from `params.member_id`.
        expected: InstallStageIdentifier,
        /// Actual member identifier declared on the registered member.
        actual: InstallStageIdentifier,
    },
    /// Pre-dispatch `admit_install_stage_composition` refused the stage plan or input forms.
    CompositionRefused(Box<InstallStageCompositionRefusal>),
    /// Holder store lease duration disagrees with stage `checkpoint_lease_ttl_millis`.
    LeaseTtlMismatch {
        /// Stage plan's declared `checkpoint_lease_ttl_millis`.
        stage_lease_ttl_millis: u64,
        /// Store plan's declared `timing_policy.lease_duration_millis`.
        store_lease_duration_millis: u64,
    },
    /// Holder store plan lacks a required table or operation capability for reconciliation.
    StoreCapabilitiesInsufficient {
        /// First missing required durable table kind, if any.
        missing_table: Option<IdempotencyRecordTableKind>,
        /// First missing required store operation kind, if any.
        missing_operation: Option<IdempotencyStoreOperationKind>,
    },
    /// Caller supplied a zero `call_started_at_unix_millis` timestamp (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroCallTimestamp,
    /// `LapsedBatch` requested `batch_limit == 0` or `batch_limit > MAX_SCAN_BATCH_RECORDS`.
    ScanBatchLimitOutOfBounds {
        /// Out-of-bounds requested batch limit.
        actual_limit: u16,
        /// Inclusive maximum scan batch bound (`MAX_SCAN_BATCH_RECORDS`).
        max_limit: u16,
    },
    /// `SingleKey` target carried an execution scope outside the admitted plan and finality mode.
    TargetScopeNotAdmitted {
        /// Disallowed execution scope on the target key.
        key_scope: ExecutionIdempotencyScopeKind,
        /// Admitted primary execution scope from the stage plan.
        plan_scope: ExecutionIdempotencyScopeKind,
        /// Admitted stage finality mode.
        finality_mode: InstallStageFinalityMode,
    },
    /// `ListLapsedRecords` failed at the `idempotency-store-port` boundary.
    LapsedBatchScanFailed {
        /// Unmodified [`IdempotencyStoreError`] preserving opaque store member-source downcasting.
        source: Box<IdempotencyStoreError>,
    },
    /// Store returned an `IdempotencyStoreOutput` variant disagreeing with the invoked operation.
    UnexpectedStoreResponse {
        /// Store operation that was invoked.
        expected_operation: IdempotencyStoreOperationKind,
        /// Operation implied by the mismatched `IdempotencyStoreOutput` variant.
        actual_operation: IdempotencyStoreOperationKind,
    },
}
