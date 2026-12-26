//! Closed reconciliation identifiers, durable bootstrap phase narrowing, validated durable phase-action sum, and boundary admission return aliases for [`super`].

use crate::declaration::FirstFinderBootstrapPhase;
use crate::port::FirstFinderStageLifecycleAction;

use super::interface_errors::FirstFinderStageReconcileValidationError;

/// Closed identifier naming every wire-coded identifier domain in [`super`] for typed unknown-name and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageReconcileDomain {
    /// Domain of [`FirstFinderStageReconcileDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`FirstFinderDurableBootstrapPhase`] (`"durable_phase"`, wire code `2_u8`).
    DurablePhase,
    /// Domain of [`FirstFinderDurableCompensablePhase`] (`"compensable_phase"`, wire code `3_u8`).
    CompensablePhase,
    /// Domain of [`FirstFinderReconcileTargetKind`] (`"target_kind"`, wire code `4_u8`).
    TargetKind,
    /// Domain of [`FirstFinderReconcileOutcomeKind`] (`"outcome_kind"`, wire code `5_u8`).
    OutcomeKind,
    /// Domain of [`FirstFinderReconcileEscalationReason`] (`"escalation_reason"`, wire code `6_u8`).
    EscalationReason,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageReconcileDomain`].
pub type FirstFinderStageReconcileDomainAdmissionReturn =
    Result<FirstFinderStageReconcileDomain, FirstFinderStageReconcileValidationError>;

/// Closed subset of [`FirstFinderBootstrapPhase`] restricted exclusively to the five asynchronous durable bootstrap phases requiring a durable idempotency key (`FF-03` to `FF-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, FF-03, FF-04, FF-05, FF-06, FF-07, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DURABLE-PHASE-COMPENSABLE-PROJECTION, BRANCH-DURABLE-PHASE-TERMINAL-PROJECTION, BRANCH-DURABLE-PHASE-RESUMABLE-PROJECTION, BRANCH-DURABLE-PHASE-REFUSE-FOREGROUND
/// // Contract: FirstFinderDurableBootstrapPhase narrows the five durable bootstrap phases with strictly ascending Ord and wire codes while refusing ForegroundCasServe.
/// // Arrange: all five FirstFinderDurableBootstrapPhase::ALL variants and FirstFinderBootstrapPhase::ForegroundCasServe.
/// // Act: round-trip names and wire codes, project finality modes, and attempt narrowing ForegroundCasServe.
/// // Assert: ALL is strictly ascending with wire codes 1..=5, finality modes match Compensable/Terminal/Resumable, and ForegroundCasServe returns Err(ForegroundPhaseNotDurable).
/// use first_finder_stage_port::declaration::{
///     FirstFinderBootstrapPhase, FirstFinderStageFinalityMode,
/// };
/// use first_finder_stage_port::reconcile::{
///     FirstFinderDurableBootstrapPhase, FirstFinderStageReconcileValidationError,
/// };
///
/// // Arrange
/// let all = FirstFinderDurableBootstrapPhase::ALL;
///
/// // Act
/// let codes = all.map(FirstFinderDurableBootstrapPhase::wire_code);
/// let finalities = all.map(FirstFinderDurableBootstrapPhase::finality_mode);
/// let fg = FirstFinderDurableBootstrapPhase::try_from_bootstrap_phase(
///     FirstFinderBootstrapPhase::ForegroundCasServe,
/// );
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]);
/// assert_eq!(
///     finalities,
///     [
///         FirstFinderStageFinalityMode::Compensable,
///         FirstFinderStageFinalityMode::Compensable,
///         FirstFinderStageFinalityMode::Terminal,
///         FirstFinderStageFinalityMode::Resumable,
///         FirstFinderStageFinalityMode::Resumable,
///     ]
/// );
/// for phase in all {
///     assert_eq!(FirstFinderDurableBootstrapPhase::try_from_name(phase.name())?, phase);
///     assert_eq!(
///         FirstFinderDurableBootstrapPhase::try_from_wire_code(phase.wire_code())?,
///         phase
///     );
/// }
/// assert_eq!(fg, Err(FirstFinderStageReconcileValidationError::ForegroundPhaseNotDurable));
/// # Ok::<(), FirstFinderStageReconcileValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderDurableBootstrapPhase {
    /// Asynchronous state-locked `FF-04` registry `deployment_id` allocation (`"registry_deployment_allocation"`, wire code `1_u8`).
    RegistryDeploymentAllocation,
    /// Asynchronous KEM setup, `k_j`-zeroized encryption, and sidecar assembly (`"kem_setup_and_encryption"`, wire code `2_u8`).
    KemSetupAndEncryption,
    /// Irreversible state-locked canonical escrow winner registration (`"escrow_race_registration"`, wire code `3_u8`).
    EscrowRaceRegistration,
    /// Post-registration persistent ciphertext/sidecar seeding and self-grant mint (`"persistent_seed_and_self_grant"`, wire code `4_u8`).
    PersistentSeedAndSelfGrant,
    /// Post-claim acknowledged escrow issuance-secret handover and erasure (`"escrow_custody_handover"`, wire code `5_u8`).
    EscrowCustodyHandover,
}

/// Two-arm boundary admission return alias for [`FirstFinderDurableBootstrapPhase`].
pub type FirstFinderDurableBootstrapPhaseAdmissionReturn =
    Result<FirstFinderDurableBootstrapPhase, FirstFinderStageReconcileValidationError>;

/// Closed subset of [`FirstFinderDurableBootstrapPhase`] restricted exclusively to pre-registration `Compensable` phases (`FF-04`, `FF-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderDurableCompensablePhase {
    /// Asynchronous state-locked `FF-04` registry `deployment_id` allocation (`"registry_deployment_allocation"`, wire code `1_u8`).
    RegistryDeploymentAllocation,
    /// Asynchronous KEM setup, `k_j`-zeroized encryption, and sidecar assembly (`"kem_setup_and_encryption"`, wire code `2_u8`).
    KemSetupAndEncryption,
}

/// Two-arm boundary admission return alias for [`FirstFinderDurableCompensablePhase`].
pub type FirstFinderDurableCompensablePhaseAdmissionReturn =
    Result<FirstFinderDurableCompensablePhase, FirstFinderStageReconcileValidationError>;

/// Closed identifier classifying whether a reconciliation pass scans a bounded batch or targets one stage key (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderReconcileTargetKind {
    /// Bounded cursor-paginated `ListLapsedRecords` batch scan (`"scan_batch"`, wire code `1_u8`).
    ScanBatch,
    /// Targeted single-key `ResumeStageByKey` recovery (`"target_key"`, wire code `2_u8`).
    TargetKey,
}

/// Two-arm boundary admission return alias for [`FirstFinderReconcileTargetKind`].
pub type FirstFinderReconcileTargetKindAdmissionReturn =
    Result<FirstFinderReconcileTargetKind, FirstFinderStageReconcileValidationError>;

/// Closed identifier classifying the per-record outcome recorded by `reconcile_first_finder_stage` (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderReconcileOutcomeKind {
    /// Lapsed lease was reclaimed and `IFirstFinderStagePort::invoke` returned conformant output (`"reconciled"`, wire code `1_u8`).
    Reconciled,
    /// Record was already settled with data-only output products (`"already_settled_outputs"`, wire code `2_u8`).
    AlreadySettledOutputs,
    /// Record was already settled with a data-only observed outside-service failure (`"already_settled_observed_failure"`, wire code `3_u8`).
    AlreadySettledObservedFailure,
    /// Record currently carries a live unexpired fencing-token lease (`"skipped_live_lease_conflict"`, wire code `4_u8`).
    SkippedLiveLeaseConflict,
    /// Record was absent or already purged from durable storage (`"skipped_record_absent"`, wire code `5_u8`).
    SkippedRecordAbsent,
    /// Scanned record belongs to an execution scope not admitted by the pass lifecycle action (`"skipped_scope_mismatch"`, wire code `6_u8`).
    SkippedScopeMismatch,
    /// Record could not be resolved automatically and requires completer operator escalation (`"unresolvable_for_escalation"`, wire code `7_u8`).
    UnresolvableForEscalation,
}

/// Two-arm boundary admission return alias for [`FirstFinderReconcileOutcomeKind`].
pub type FirstFinderReconcileOutcomeKindAdmissionReturn =
    Result<FirstFinderReconcileOutcomeKind, FirstFinderStageReconcileValidationError>;

/// Closed identifier classifying why an unresolvable record requires operator escalation (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderReconcileEscalationReason {
    /// `IFirstFinderStagePort::invoke` returned an unresolvable stage error (`"stage_port_failure"`, wire code `1_u8`).
    StagePortFailure,
    /// `call_idempotency_store` (`ResumeStageByKey`) returned an unresolvable store error (`"store_resume_failure"`, wire code `2_u8`).
    StoreResumeFailure,
    /// Reused idempotency key carried a divergent input fingerprint or deduplication identity (`"key_payload_mismatch"`, wire code `3_u8`).
    KeyPayloadMismatch,
    /// Store reported a superseded or ahead-of-grant fencing token during resume (`"superseded_fencing_token"`, wire code `4_u8`).
    SupersededFencingToken,
    /// Single-use settled output slot had already been claimed and erased (`"already_claimed_single_use_output"`, wire code `5_u8`).
    AlreadyClaimedSingleUseOutput,
    /// Store returned an output arm other than `StageResumedOrReplay` on `ResumeStageByKey` (`"unexpected_store_output_arm"`, wire code `6_u8`).
    UnexpectedStoreOutputArm,
    /// Stage lease scan returned a `SagaRun` record or `SagaRun`-scoped key in `StageLeasesAndOutcomes` (`"unexpected_saga_run_key"`, wire code `7_u8`).
    UnexpectedSagaRunKey,
    /// Post-invoke stage output violated accepted output form or checkpoint key/token conformance (`"post_invoke_output_conformance"`, wire code `8_u8`).
    PostInvokeOutputConformance,
}

/// Two-arm boundary admission return alias for [`FirstFinderReconcileEscalationReason`].
pub type FirstFinderReconcileEscalationReasonAdmissionReturn =
    Result<FirstFinderReconcileEscalationReason, FirstFinderStageReconcileValidationError>;

/// Boundary constructor parameters for [`FirstFinderDurablePhaseAction::try_new`] (`FF-03` to `FF-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderDurablePhaseActionConstructorParams {
    /// Target First Finder bootstrap phase (must narrow to a durable phase).
    pub target_phase: FirstFinderBootstrapPhase,
    /// Requested reconciliation lifecycle action (`Execute`, `FinalizeProvisional`, or `CompensateProvisional`).
    pub lifecycle_action: FirstFinderStageLifecycleAction,
}

/// Two-arm boundary constructor return alias for [`FirstFinderDurablePhaseAction::try_new`].
pub type FirstFinderDurablePhaseActionReturn =
    Result<FirstFinderDurablePhaseAction, FirstFinderStageReconcileValidationError>;

/// Validated durable phase-action sum making foreground reconciliation and provisional finalization/compensation on `Terminal` or `Resumable` phases unrepresentable (`FF-03` to `FF-07`).
///
/// # Examples
///
/// ```
/// // Covers: FF-03, FF-05, BRANCH-PHASE-ACTION-REFUSE-FOREGROUND, BRANCH-PHASE-ACTION-REFUSE-DISALLOWED-LIFECYCLE, BRANCH-PHASE-ACTION-ADMITTED
/// // Contract: FirstFinderDurablePhaseAction::try_new admits Execute across durable phases and provisional actions solely on Compensable durable phases while refusing ForegroundCasServe and non-Compensable provisional actions.
/// // Arrange: constructor params for CompensateProvisional on KemSetupAndEncryption, Execute on ForegroundCasServe, and FinalizeProvisional on EscrowRaceRegistration.
/// // Act: call FirstFinderDurablePhaseAction::try_new on all three pairs and convert the admitted pair via into_port_phase_action().
/// // Assert: KemSetupAndEncryption+CompensateProvisional succeeds and projects Compensable finality, ForegroundCasServe returns ForegroundPhaseNotDurable, and EscrowRaceRegistration+FinalizeProvisional returns LifecycleActionDisallowedForPhase.
/// use first_finder_stage_port::declaration::{
///     FirstFinderBootstrapPhase, FirstFinderStageFinalityMode,
/// };
/// use first_finder_stage_port::port::{
///     FirstFinderCompensableBootstrapPhase, FirstFinderStageLifecycleAction,
///     FirstFinderValidatedPhaseAction,
/// };
/// use first_finder_stage_port::reconcile::{
///     FirstFinderDurableBootstrapPhase, FirstFinderDurablePhaseAction,
///     FirstFinderDurablePhaseActionConstructorParams, FirstFinderStageReconcileValidationError,
/// };
///
/// // Arrange & Act
/// let admitted = FirstFinderDurablePhaseAction::try_new(
///     FirstFinderDurablePhaseActionConstructorParams {
///         target_phase: FirstFinderBootstrapPhase::KemSetupAndEncryption,
///         lifecycle_action: FirstFinderStageLifecycleAction::CompensateProvisional,
///     },
/// )?;
/// let fg = FirstFinderDurablePhaseAction::try_new(
///     FirstFinderDurablePhaseActionConstructorParams {
///         target_phase: FirstFinderBootstrapPhase::ForegroundCasServe,
///         lifecycle_action: FirstFinderStageLifecycleAction::Execute,
///     },
/// );
/// let terminal_finalize = FirstFinderDurablePhaseAction::try_new(
///     FirstFinderDurablePhaseActionConstructorParams {
///         target_phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
///         lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
///     },
/// );
///
/// // Assert
/// assert_eq!(admitted.target_phase(), FirstFinderDurableBootstrapPhase::KemSetupAndEncryption);
/// assert_eq!(admitted.finality_mode(), FirstFinderStageFinalityMode::Compensable);
/// assert_eq!(
///     admitted.into_port_phase_action(),
///     FirstFinderValidatedPhaseAction::CompensateProvisional {
///         target_phase: FirstFinderCompensableBootstrapPhase::KemSetupAndEncryption,
///     }
/// );
/// assert_eq!(fg, Err(FirstFinderStageReconcileValidationError::ForegroundPhaseNotDurable));
/// assert_eq!(
///     terminal_finalize,
///     Err(FirstFinderStageReconcileValidationError::LifecycleActionDisallowedForPhase {
///         phase: FirstFinderDurableBootstrapPhase::EscrowRaceRegistration,
///         finality_mode: FirstFinderStageFinalityMode::Terminal,
///         lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
///     })
/// );
/// # Ok::<(), FirstFinderStageReconcileValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderDurablePhaseAction {
    /// Normal stage execution across any of the five asynchronous durable phases.
    Execute {
        /// Target durable First Finder bootstrap phase.
        target_phase: FirstFinderDurableBootstrapPhase,
    },
    /// Idempotent provisional finalization targeting a `Compensable` durable phase exclusively.
    FinalizeProvisional {
        /// Target `Compensable` durable bootstrap phase.
        target_phase: FirstFinderDurableCompensablePhase,
    },
    /// Idempotent provisional compensation targeting a `Compensable` durable phase exclusively.
    CompensateProvisional {
        /// Target `Compensable` durable bootstrap phase.
        target_phase: FirstFinderDurableCompensablePhase,
    },
}
