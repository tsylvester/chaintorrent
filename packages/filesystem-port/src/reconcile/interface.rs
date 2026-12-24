//! Collaborator, plan, directive, payload, outcome, and function-pointer types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, OutputSlotCustodyMode, StageIdempotencyKey,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier,
    IdempotencyStorePlanParams, ObservedSettlementOutcomeRecord, OutcomeOutputSlotDeclaration,
    SingleUseCustodySlot, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::{CustodyCommitConfirmation, SettledOutputSlotClaimEntry};
use protocol_products::merkle_commitment::{MerkleRootForm, MerkleRootProduct};

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemDeclaration, FilesystemFinalityDeclaration,
    FilesystemIdentifier, FilesystemOutputFormDescriptor, FilesystemStagePlanParams,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
};
use crate::port::{
    CompensableRollbackMode, FilesystemEntryKind, FilesystemOutput, FilesystemTargetPath,
    IFilesystemPort,
};

pub use super::interface_error::{FilesystemReconcileContextError, FilesystemReconcileError};
pub use super::interface_identifiers::{
    FILESYSTEM_MERKLE_OUTCOME_SUMMARY_BYTES, FILESYSTEM_NO_EFFECT_OBSERVED_FACT_BYTES,
    FILESYSTEM_OUTCOME_FACT_FRAME_VERSION, FILESYSTEM_PUBLIC_OUTCOME_SUMMARY_BYTES,
    FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX, FilesystemNoEffectSettlementPolicy,
    FilesystemNoEffectSettlementPolicyReconcileAdmissionReturn, FilesystemReconcileDisposition,
    FilesystemReconcileDispositionReconcileAdmissionReturn, FilesystemReconcileDomain,
    FilesystemReconcileDomainReconcileAdmissionReturn, FilesystemReconcileOutcomeKind,
    FilesystemReconcileOutcomeKindReconcileAdmissionReturn, FilesystemTargetProbeState,
    FilesystemTargetProbeStateReconcileAdmissionReturn,
};

/// Shared dynamically dispatchable [`IFilesystemPort`] handle stored inside [`FilesystemReconcileRegisteredMember`].
pub type SharedFilesystemPort = Arc<dyn IFilesystemPort>;

/// Deterministic ordered member map keying constructed [`FilesystemReconcileRegisteredMember`] entries by [`FilesystemIdentifier`].
pub type FilesystemReconcileMemberMap =
    BTreeMap<FilesystemIdentifier, FilesystemReconcileRegisteredMember>;

/// Direct two-arm reconciliation return yielding [`ReconcileFilesystemStageSuccessReturn`] or [`FilesystemReconcileError`].
pub type ReconcileFilesystemStageReturn =
    Result<ReconcileFilesystemStageSuccessReturn, FilesystemReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_filesystem_stage`].
pub type ReconcileFilesystemStageFuture<'a> =
    Pin<Box<dyn Future<Output = ReconcileFilesystemStageReturn> + Send + 'a>>;

/// Four-slot standalone function pointer signature implemented by [`super::reconcile_filesystem_stage`].
pub type ReconcileFilesystemStageFn = for<'a> fn(
    &'a ReconcileFilesystemStageDeps,
    ReconcileFilesystemStageParams,
    ReconcileFilesystemStagePayload,
) -> ReconcileFilesystemStageFuture<'a>;

/// Constructed least-authority [`IFilesystemPort`] adapter handle paired with its [`FilesystemDeclaration`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-REGISTERED-MEMBER-AND-OUTCOME-METADATA-ONLY-DEBUG
/// // Contract: FilesystemReconcileRegisteredMember formats declaration metadata alone via Debug without requiring Debug on dyn IFilesystemPort or leaking private adapter state.
/// // Arrange: a non-Debug IFilesystemPort implementer holding a private sentinel string paired with a FilesystemDeclaration.
/// // Act: wrap both in FilesystemReconcileRegisteredMember and format via std::fmt::Debug.
/// // Assert: Debug text names FilesystemReconcileRegisteredMember and Os while omitting the private sentinel string.
/// use std::collections::BTreeSet;
/// use std::sync::Arc;
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use filesystem_port::declaration::{
///     FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationParams,
///     FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
///     FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
///     FilesystemPathFormDescriptor, PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::port::{
///     FilesystemOutput, FilesystemPortCallFuture, FilesystemPortCallParams,
///     FilesystemPortCallPayload, IFilesystemPort,
/// };
/// use filesystem_port::reconcile::FilesystemReconcileRegisteredMember;
///
/// struct OpaqueFsAdapter {
///     private_sentinel: &'static str,
/// }
///
/// impl IFilesystemPort for OpaqueFsAdapter {
///     fn invoke<'a>(
///         &'a self,
///         _params: FilesystemPortCallParams,
///         _payload: FilesystemPortCallPayload,
///     ) -> FilesystemPortCallFuture<'a> {
///         let _ = self.private_sentinel;
///         Box::pin(async {
///             unreachable!("unused in metadata Debug example") as Result<FilesystemOutput, _>
///         })
///     }
/// }
///
/// // Arrange
/// let path_form = FilesystemPathFormDescriptor::RootDirectory {
///     holder_scope: FilesystemHolderScope::ConfigurationStore,
///     includes_same_volume_staging_dir: true,
/// };
/// let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
///     finality_mode: FilesystemFinalityMode::Resumable,
///     compensable_wiring: None,
///     crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     can_refuse_after_admission: true,
///     refusal_can_follow_effect: false,
/// })?;
/// let declaration = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
///     identifier: FilesystemIdentifier::Os,
///     holder_scope: FilesystemHolderScope::ConfigurationStore,
///     admitted_operations: BTreeSet::from([FilesystemOperationKind::EnsureScopedDirectory]),
///     admitted_path_forms: BTreeSet::from([path_form]),
///     admitted_permission_forms: BTreeSet::from([
///         PrincipalPermissionFormDescriptor::DirectoryExclusive,
///     ]),
///     admitted_atomic_write_forms: BTreeSet::new(),
///     admitted_single_use_forms: BTreeSet::new(),
///     admitted_finality_declarations: BTreeSet::from([finality]),
///     max_supported_io_bytes: 4_096,
///     max_supported_deadline_millis: 5_000,
/// })?;
/// let member = FilesystemReconcileRegisteredMember {
///     declaration,
///     port: Arc::new(OpaqueFsAdapter {
///         private_sentinel: "FS_PRIVATE_SENTINEL_9A3C",
///     }),
/// };
///
/// // Act
/// let rendered = format!("{member:?}");
///
/// // Assert
/// assert!(rendered.contains("FilesystemReconcileRegisteredMember"));
/// assert!(rendered.contains("Os"));
/// assert!(!rendered.contains("FS_PRIVATE_SENTINEL_9A3C"));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct FilesystemReconcileRegisteredMember {
    /// Selected filesystem adapter member's capability, scope, and bound declaration.
    pub declaration: FilesystemDeclaration,
    /// Shared dynamically dispatchable [`IFilesystemPort`] handle.
    pub port: SharedFilesystemPort,
}

/// Collaborator dependency bundle for [`super::reconcile_filesystem_stage`] holding solely constructed `IFilesystemPort` members and `IdempotencyStoreCallDeps`.
#[derive(Clone, Debug)]
pub struct ReconcileFilesystemStageDeps {
    /// Ordered map of constructed filesystem members keyed by [`FilesystemIdentifier`].
    pub filesystem_members: FilesystemReconcileMemberMap,
    /// Durable idempotency-store collaborator map handed directly to `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
}

/// Admitted filesystem, optional companion probe/cleanup, and durable idempotency-store plan parameters for [`super::reconcile_filesystem_stage`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconcileFilesystemStageParams {
    /// Selected filesystem adapter member identifier.
    pub filesystem_identifier: FilesystemIdentifier,
    /// Mutating filesystem stage plan parameters being reconciled.
    pub stage_plan_params: FilesystemStagePlanParams,
    /// Optional admitted `ReadCommittedEntry` plan on the same scope and `target_path_form` for pre-resume committed-target probing.
    pub optional_target_probe_plan_params: Option<FilesystemStagePlanParams>,
    /// Optional admitted `RemoveScopedEntry` plan targeting `SameVolumeStagingTemp` for cleaning up orphaned superseded `.tmp` staging files.
    pub optional_staging_cleanup_plan_params: Option<FilesystemStagePlanParams>,
    /// Selected durable idempotency-store member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
}

/// Closed five-arm mutating reconciliation directive projected onto [`crate::port::FilesystemResumeOperationDirective`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-DIRECTIVE-OPERATION-AND-RESUME-PROJECTION
/// // Contract: FilesystemReconcileDirective maps each mutating variant to its FilesystemOperationKind and projects AtomicWrite onto either optional_override_staging_key or derived_prior_staging_key.
/// // Arrange: one AtomicWrite directive without override key and one with an explicit override key, plus two distinct StagingTempKeyDescriptors.
/// // Act: query operation_kind() and convert both directives via into_resume_directive.
/// // Assert: both report AtomicTempThenRenameWrite, the unoverridden directive uses derived_key, and the overridden directive retains override_key.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use filesystem_port::declaration::{
///     AtomicTargetReplacementPolicy, FilesystemOperationKind, StagingTempKeyDescriptor,
///     StagingTempKeyParams,
/// };
/// use filesystem_port::port::FilesystemResumeOperationDirective;
/// use filesystem_port::reconcile::FilesystemReconcileDirective;
///
/// // Arrange
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let derived_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
///     idempotency_key: &stage_key,
///     fencing_token: FencingToken::initial(),
/// })?;
/// let override_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
///     idempotency_key: &stage_key,
///     fencing_token: FencingToken::initial().advance()?,
/// })?;
/// let default_dir = FilesystemReconcileDirective::AtomicWrite {
///     replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
///     settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
///     optional_expected_byte_length: Some(128),
///     optional_override_staging_key: None,
/// };
/// let override_dir = FilesystemReconcileDirective::AtomicWrite {
///     replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
///     settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
///     optional_expected_byte_length: Some(128),
///     optional_override_staging_key: Some(override_key.clone()),
/// };
///
/// // Act
/// let op = default_dir.operation_kind();
/// let resume_default = default_dir.into_resume_directive(derived_key.clone());
/// let resume_override = override_dir.into_resume_directive(derived_key.clone());
///
/// // Assert
/// assert_eq!(op, FilesystemOperationKind::AtomicTempThenRenameWrite);
/// assert_eq!(
///     resume_default,
///     FilesystemResumeOperationDirective::AtomicWrite {
///         prior_staging_key: derived_key,
///         replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
///         settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
///         optional_expected_byte_length: Some(128),
///     }
/// );
/// assert_eq!(
///     resume_override,
///     FilesystemResumeOperationDirective::AtomicWrite {
///         prior_staging_key: override_key,
///         replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
///         settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
///         optional_expected_byte_length: Some(128),
///     }
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FilesystemReconcileDirective {
    /// Re-converge or verify a holder-scoped directory and its intended-principal permissions.
    EnsureDirectory,
    /// Reconcile or promote a previously staged atomic write under derived or overridden staging key.
    AtomicWrite {
        /// Target replacement or provisional backup-swap policy.
        replacement_policy: AtomicTargetReplacementPolicy,
        /// Durable settled output-slot custody mode.
        settled_output_custody: OutputSlotCustodyMode,
        /// Optional expected committed/staged byte length.
        optional_expected_byte_length: Option<u64>,
        /// Optional explicit staging key overriding `(stage_key, previous_lapsed_token)` derivation.
        optional_override_staging_key: Option<StagingTempKeyDescriptor>,
    },
    /// Resume retirement of `{holder_root}/tmp/<provisional_staging_key>.bak` on saga finalization.
    FinalizeProvisional {
        /// Lease-fenced staging key of the provisional write being finalized.
        provisional_staging_key: StagingTempKeyDescriptor,
    },
    /// Resume rollback of a provisional write on saga compensation.
    CompensateProvisional {
        /// Lease-fenced staging key of the provisional write being rolled back.
        provisional_staging_key: StagingTempKeyDescriptor,
        /// Explicit rollback mode (`RestoreProvisionalBackup` vs `RemoveNewlyCreatedTarget`).
        rollback_mode: CompensableRollbackMode,
    },
    /// Resume idempotent removal of a holder-scoped entry.
    RemoveEntry,
}

/// Per-invocation reconciliation payload carrying stage key, caller clock timestamp, directive, target path, custody slot expectations, and no-effect policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileFilesystemStagePayload {
    /// Non-`SagaRun` stage, inner-call, compensation, or finalizer idempotency key.
    pub stage_key: StageIdempotencyKey,
    /// Caller's `clock-port`-issued start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub reconcile_started_at_unix_millis: u64,
    /// Mutating reconciliation directive aligned with `params.stage_plan_params.operation_kind()`.
    pub directive: FilesystemReconcileDirective,
    /// Validated holder-scoped target path acted upon.
    pub target_path: FilesystemTargetPath,
    /// Intended-principal permission posture (`SI-05`).
    pub principal_permission: PrincipalPermissionFormDescriptor,
    /// Optional verified Merkle commitment root product (`PR-04`).
    pub optional_merkle_root: Option<MerkleRootProduct>,
    /// Optional completer scan pin matching `resumed_stage.previous_lapsed_token`.
    pub optional_expected_lapsed_token: Option<FencingToken>,
    /// Optional completer scan pin matching the persisted stage `InputFingerprint`.
    pub optional_expected_fingerprint: Option<InputFingerprint>,
    /// Positional custodied single-use input slot descriptors (`0..slot_count`).
    pub custodied_input_slots: Vec<SingleUseCustodySlotForm>,
    /// Expected data-only `OutputProducts` settlement outcome record form descriptor.
    pub expected_outcome_form: IdempotencyOutcomeRecordForm,
    /// Policy governing post-reclamation `ValueRefusal` confirming zero committed target mutation.
    pub no_effect_settlement_policy: FilesystemNoEffectSettlementPolicy,
}

/// Secret-free summary of an optional pre-resume `ReadCommittedEntry` (`ReportAbsent`) committed-target probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemTargetProbeSummary {
    /// Whether the probe ran and whether the committed target was observed absent or present.
    pub probe_state: FilesystemTargetProbeState,
    /// Observed entry kind (`Directory` or `RegularFile`) when `probe_state == ObservedPresent`.
    pub observed_entry_kind: Option<FilesystemEntryKind>,
    /// Observed intended-principal permission posture when `probe_state == ObservedPresent`.
    pub observed_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Observed committed byte length when `probe_state == ObservedPresent`.
    pub observed_byte_length: Option<u64>,
    /// Observed verified Merkle commitment root form when `probe_state == ObservedPresent`.
    pub observed_merkle_root_form: Option<MerkleRootForm>,
}

/// Replayed settled `OutputProducts` outcome returned when `ResumeStageByKey` finds the stage already settled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesystemSettledReplayOutcome {
    /// Settled stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Computed stage [`FilesystemOutputFormDescriptor`].
    pub output_form: FilesystemOutputFormDescriptor,
    /// Replayed data-only `OutputProducts` [`IdempotencyOutcomeRecord`].
    pub outcome_record: IdempotencyOutcomeRecord,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Current per-slot multi-use or claim-once availability statuses.
    pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>,
}

/// Committed reconciliation outcome returned when a reclaimed stage converges on disk and settles data-only `OutputProducts`.
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FilesystemReconciledCommitOutcome {
    /// Reconciled stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Monotonically advanced authoritative [`FencingToken`] under which settlement committed.
    pub reclaimed_fencing_token: FencingToken,
    /// Superseded lapsed [`FencingToken`] reclaimed by this reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Summary of any pre-resume committed-target probe.
    pub target_probe: FilesystemTargetProbeSummary,
    /// Whether an orphaned superseded `{holder_root}/tmp/<key>.tmp` file was unlinked during cleanup.
    pub superseded_staging_temp_removed: bool,
    /// Validated [`FilesystemOutput`] produced by target-probe convergence or `ResumeByKey` execution.
    pub filesystem_output: FilesystemOutput,
    /// Committed data-only `OutputProducts` [`IdempotencyOutcomeRecord`].
    pub outcome_record: IdempotencyOutcomeRecord,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Custody commit confirmations for any claim-once single-use output slots persisted on settlement.
    pub output_custody_confirmations: Vec<CustodyCommitConfirmation>,
}

/// Move-only settled no-effect outcome releasing unconsumed single-use inputs once by move (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FilesystemSettledNoEffectOutcome {
    /// Reconciled stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Monotonically advanced authoritative [`FencingToken`] under which no-effect settlement committed.
    pub reclaimed_fencing_token: FencingToken,
    /// Superseded lapsed [`FencingToken`] reclaimed by this reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Summary of any pre-resume committed-target probe.
    pub target_probe: FilesystemTargetProbeSummary,
    /// Whether a partial `{holder_root}/tmp/<key>.tmp` file was unlinked during cleanup.
    pub superseded_staging_temp_removed: bool,
    /// Narrowed data-only `NoEffectObserved` [`ObservedSettlementOutcomeRecord`].
    pub observed_outcome_record: ObservedSettlementOutcomeRecord,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Unconsumed single-use inputs released once by move upon durable custody erasure.
    pub released_unconsumed_inputs: RecoveredSingleUseInputs,
}

/// Move-only closed three-arm success outcome returned by [`super::reconcile_filesystem_stage`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ReconcileFilesystemStageSuccessReturn {
    /// Stage was already settled as `OutputProducts` when `ResumeStageByKey` ran.
    AlreadySettledReplay(Box<FilesystemSettledReplayOutcome>),
    /// Reclaimed lapsed stage converged on disk and settled data-only `OutputProducts`.
    ReconciledCommitted(Box<FilesystemReconciledCommitOutcome>),
    /// Confirmed zero committed mutation and settled data-only `NoEffectObserved` releasing single-use inputs once.
    SettledNoEffect(Box<FilesystemSettledNoEffectOutcome>),
}

/// Result of an optional pre-resume committed-target probe inside [`super::probe_and_cleanup`].
pub(super) struct TargetProbeOutcome {
    pub(super) summary: FilesystemTargetProbeSummary,
    pub(super) short_circuit_output: Option<FilesystemOutput>,
}

/// Internal two-arm return alias for pre-resume target probing.
pub(super) type ProbeOutcomeReturn = Result<TargetProbeOutcome, FilesystemReconcileError>;

/// Internal two-arm return alias for optional superseded `.tmp` staging cleanup.
pub(super) type CleanupOutcomeReturn = Result<bool, FilesystemReconcileError>;

/// Timed success outcome produced by internal reconciliation helpers ahead of telemetry emission.
pub(super) struct TimedReconcileSuccess {
    pub(super) outcome: ReconcileFilesystemStageSuccessReturn,
    pub(super) duration_millis: u64,
}

/// Timed failure outcome produced by internal reconciliation helpers ahead of telemetry emission.
pub(super) struct TimedReconcileFailure {
    pub(super) error: FilesystemReconcileError,
    pub(super) duration_millis: u64,
}

/// Internal two-arm timed reconciliation outcome alias.
pub(super) type ReconcileTimedOutcome = Result<TimedReconcileSuccess, TimedReconcileFailure>;

/// Validated pre-reclamation stage finality, output forms, and expected single output slot.
pub(super) struct ValidatedReconcilePlan {
    pub(super) finality: FilesystemFinalityDeclaration,
    pub(super) computed_output_form: FilesystemOutputFormDescriptor,
    pub(super) optional_probe_output_form: Option<FilesystemOutputFormDescriptor>,
    pub(super) expected_output_slot: OutcomeOutputSlotDeclaration,
}

/// Internal two-arm return alias for pre-reclamation validation.
pub(super) type ValidatedReconcilePlanReturn =
    Result<ValidatedReconcilePlan, FilesystemReconcileError>;

/// Internal two-arm unit validation return alias.
pub(super) type ValidationUnitReturn = Result<(), FilesystemReconcileError>;

/// Borrowed reconciliation settlement context passed to internal settlement helpers.
pub(super) struct ReconcileSettleContext<'a> {
    pub(super) deps: &'a ReconcileFilesystemStageDeps,
    pub(super) registered: &'a FilesystemReconcileRegisteredMember,
    pub(super) params: &'a ReconcileFilesystemStageParams,
    pub(super) payload: &'a ReconcileFilesystemStagePayload,
    pub(super) validated: &'a ValidatedReconcilePlan,
    pub(super) prior_staging_key: &'a StagingTempKeyDescriptor,
    pub(super) target_probe: FilesystemTargetProbeSummary,
}

/// Internal two-arm return alias for single-use custody slot partitioning on settlement.
pub(super) type SingleUseCustodyPartitionReturn =
    Result<Vec<SingleUseCustodySlot>, FilesystemReconcileError>;

/// Internal two-arm return alias for data-only committed output summary framing.
pub(super) type CommittedSummaryBytesReturn = Result<Vec<u8>, FilesystemReconcileError>;
