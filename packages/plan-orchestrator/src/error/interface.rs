//! Public constants, closed-set identifiers, validated attribution identifiers, and constructor-validation error surface for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

/// Maximum byte length of a validated workflow [`StageId`] (`128`).
pub const MAX_STAGE_ID_BYTE_LENGTH: usize = 128;

/// Maximum byte length of a validated canonical input or output [`SlotName`] (`128`).
pub const MAX_SLOT_NAME_BYTE_LENGTH: usize = 128;

/// Maximum node length of a declaration-graph or plan DAG cycle path (`64`).
pub const MAX_CYCLE_PATH_LENGTH: usize = 64;

/// Maximum number of reverse-topological compensation failures carried on one [`super::OrchestratorError`] (`256`).
pub const MAX_COMPENSATION_FAILURE_COUNT: usize = 256;

/// Maximum number of unconsumed single-use recovery entries carried on one [`super::OrchestratorError`] (`256`).
pub const MAX_RECOVERED_SINGLE_USE_INPUT_COUNT: usize = 256;

/// Closed identifier enumerating all `46` upstream Ring 2a family ports governed by `plan-orchestrator`.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, BRANCH-FAMILY-ID-SPELLING, BRANCH-FAMILY-ID-FROM-NAME-ADMITTED, BRANCH-FAMILY-ID-FROM-NAME-UNKNOWN
/// // Contract: OrchestratorFamilyIdentifier maps each closed variant to a canonical snake-case spelling, round-trips try_from_name, and refuses unknown names with byte length alone.
/// // Arrange: OrchestratorFamilyIdentifier::Chain and an unrecognized candidate spelling.
/// // Act: read name(), round-trip try_from_name(name), and call try_from_name on the unknown candidate.
/// // Assert: name equals "chain", round-trip returns Ok(Chain), and unknown input returns Err(UnknownFamilySpelling { actual_byte_length: 7 }).
/// use plan_orchestrator::error::{ErrorPrimitiveValidationError, OrchestratorFamilyIdentifier};
///
/// // Arrange
/// let family = OrchestratorFamilyIdentifier::Chain;
///
/// // Act
/// let spelling = family.name();
/// let admitted = OrchestratorFamilyIdentifier::try_from_name(spelling)?;
/// let refused = OrchestratorFamilyIdentifier::try_from_name("unknown");
///
/// // Assert
/// assert_eq!(spelling, "chain");
/// assert_eq!(admitted, OrchestratorFamilyIdentifier::Chain);
/// assert_eq!(
///     refused,
///     Err(ErrorPrimitiveValidationError::UnknownFamilySpelling {
///         actual_byte_length: 7,
///     })
/// );
/// # Ok::<(), ErrorPrimitiveValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrchestratorFamilyIdentifier {
    /// `artifact-verifier-port` family (`"artifact_verifier"`).
    ArtifactVerifier,
    /// `at-rest-cipher-port` family (`"at_rest_cipher"`).
    AtRestCipher,
    /// `cas-port` family (`"cas"`).
    Cas,
    /// `chain-port` family (`"chain"`).
    Chain,
    /// `chain-forms-port` family (`"chain_forms"`).
    ChainForms,
    /// `cipher-port` family (`"cipher"`).
    Cipher,
    /// `claim-stage-port` family (`"claim_stage"`).
    ClaimStage,
    /// `claim-verifier-port` family (`"claim_verifier"`).
    ClaimVerifier,
    /// `clock-port` family (`"clock"`).
    Clock,
    /// `consumption-stage-port` family (`"consumption_stage"`).
    ConsumptionStage,
    /// `credential-store-port` family (`"credential_store"`).
    CredentialStore,
    /// `custody-port` family (`"custody"`).
    Custody,
    /// `delivery-stage-port` family (`"delivery_stage"`).
    DeliveryStage,
    /// `discovery-port` family (`"discovery"`).
    Discovery,
    /// `entropy-port` family (`"entropy"`).
    Entropy,
    /// `envelope-port` family (`"envelope"`).
    Envelope,
    /// `filesystem-port` family (`"filesystem"`).
    Filesystem,
    /// `firewall-port` family (`"firewall"`).
    Firewall,
    /// `first-finder-stage-port` family (`"first_finder_stage"`).
    FirstFinderStage,
    /// `hashing-port` family (`"hashing"`).
    Hashing,
    /// `idempotency-store-port` family (`"idempotency_store"`).
    IdempotencyStore,
    /// `identity-port` family (`"identity"`).
    Identity,
    /// `identity-stage-port` family (`"identity_stage"`).
    IdentityStage,
    /// `ingest-port` family (`"ingest"`).
    Ingest,
    /// `install-stage-port` family (`"install_stage"`).
    InstallStage,
    /// `ipc-port` family (`"ipc"`).
    Ipc,
    /// `kdf-port` family (`"kdf"`).
    Kdf,
    /// `kem-port` family (`"kem"`).
    Kem,
    /// `lifecycle-port` family (`"lifecycle"`).
    Lifecycle,
    /// `operator-escalation-port` family (`"operator_escalation"`).
    OperatorEscalation,
    /// `package-host-port` family (`"package_host"`).
    PackageHost,
    /// `pairing-stage-port` family (`"pairing_stage"`).
    PairingStage,
    /// `payment-port` family (`"payment"`).
    Payment,
    /// `platform-paths-port` family (`"platform_paths"`).
    PlatformPaths,
    /// `proof-port` family (`"proof"`).
    Proof,
    /// `publish-stage-port` family (`"publish_stage"`).
    PublishStage,
    /// `publisher-proof-port` family (`"publisher_proof"`).
    PublisherProof,
    /// `redirect-port` family (`"redirect"`).
    Redirect,
    /// `resolution-stage-port` family (`"resolution_stage"`).
    ResolutionStage,
    /// `seed-host-port` family (`"seed_host"`).
    SeedHost,
    /// `sidecar-stage-port` family (`"sidecar_stage"`).
    SidecarStage,
    /// `signature-port` family (`"signature"`).
    Signature,
    /// `storage-port` family (`"storage"`).
    Storage,
    /// `submission-port` family (`"submission"`).
    Submission,
    /// `transport-port` family (`"transport"`).
    Transport,
    /// `wallet-port` family (`"wallet"`).
    Wallet,
}

/// Two-arm boundary admission return type for [`OrchestratorFamilyIdentifier::try_from_name`].
pub type OrchestratorFamilyIdentifierReturn =
    Result<OrchestratorFamilyIdentifier, ErrorPrimitiveValidationError>;

/// Closed safe non-bypass recovery guidance identifier emitted by pre-run refusals and [`super::OrchestratorError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrchestratorRecoveryAction {
    /// Fix the rejected plan document and retry intake (`"fix_plan_document_and_retry"`).
    FixPlanDocumentAndRetry,
    /// Correct the rejected member settings and retry admission (`"correct_member_settings_and_retry"`).
    CorrectMemberSettingsAndRetry,
    /// Restore service reachability for pre-fold declaration reads and retry (`"restore_service_reachability_and_retry"`).
    RestoreServiceReachabilityAndRetry,
    /// Resolve the incompatible DAG or declaration composition and retry fold admission (`"resolve_incompatible_composition_and_retry"`).
    ResolveIncompatibleCompositionAndRetry,
    /// Inspect the triggering stage failure and retry with recovered unconsumed single-use inputs (`"inspect_triggering_stage_and_retry_with_recovered_inputs"`).
    InspectTriggeringStageAndRetryWithRecoveredInputs,
    /// Inspect the recorded [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`] (`"inspect_observed_settlement_outcome"`).
    InspectObservedSettlementOutcome,
    /// Await background lapsed-lease reconciliation through the completer (`"await_lapsed_lease_reconciliation"`).
    AwaitLapsedLeaseReconciliation,
    /// Escalate the failure or halted compensation to an operator for reconciliation (`"escalate_to_operator_for_reconciliation"`).
    EscalateToOperatorForReconciliation,
}

/// Closed runtime failure disposition classifying [`super::OrchestratorError`] custody and single-use recovery rules.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, BRANCH-DISPOSITION-SPELLING, BRANCH-DISPOSITION-ADMITS-TRIGGER-RECOVERY, BRANCH-DISPOSITION-REFUSES-TRIGGER-RECOVERY, BRANCH-DISPOSITION-FORBIDS-ALL-RECOVERY-REPLAYED, BRANCH-DISPOSITION-ALLOWS-RECOVERY-NON-REPLAYED
/// // Contract: OrchestratorFailureDisposition maps variants to canonical spellings, permits triggering-stage recovery only on ValueRefusal/PreEffectFailure, and forbids all recovery only on ReplayedFailure.
/// // Arrange: PreEffectFailure, SettledPostEffectFailure, and ReplayedFailure dispositions.
/// // Act: inspect name(), admits_triggering_stage_single_use_recovery(), and forbids_all_single_use_recovery().
/// // Assert: spellings and recovery predicates match custody and replay rules.
/// use plan_orchestrator::error::OrchestratorFailureDisposition;
///
/// // Arrange
/// let pre_effect = OrchestratorFailureDisposition::PreEffectFailure;
/// let settled = OrchestratorFailureDisposition::SettledPostEffectFailure;
/// let replayed = OrchestratorFailureDisposition::ReplayedFailure;
///
/// // Act
/// let pre_effect_name = pre_effect.name();
/// let pre_effect_trigger = pre_effect.admits_triggering_stage_single_use_recovery();
/// let settled_trigger = settled.admits_triggering_stage_single_use_recovery();
/// let replayed_forbids_all = replayed.forbids_all_single_use_recovery();
/// let settled_forbids_all = settled.forbids_all_single_use_recovery();
///
/// // Assert
/// assert_eq!(pre_effect_name, "pre_effect_failure");
/// assert!(pre_effect_trigger);
/// assert!(!settled_trigger);
/// assert!(replayed_forbids_all);
/// assert!(!settled_forbids_all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrchestratorFailureDisposition {
    /// Value or receipt refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible effect entered durable store custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Failure observed after an irreversible external effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible external effect remained in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
    /// Replayed terminal failure carrying an observed settlement record and zero single-use wrappers (`"replayed_failure"`).
    ReplayedFailure,
}

/// Closed origin classification distinguishing triggering-stage vs unexecuted downstream recovered single-use inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveredInputOrigin {
    /// Input belonging to the stage that raised the triggering failure (`"triggering_stage"`).
    TriggeringStage,
    /// Input queued for an unexecuted downstream DAG stage (`"unexecuted_downstream_stage"`).
    UnexecutedDownstreamStage,
}

/// Closed stage finality classification governing DAG fold finality ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StageFinalityMode {
    /// Stage whose effect can be reversed via a wired compensation handler and finalized after the refusal window (`"compensable"`).
    Compensable,
    /// Stage whose durable idempotency record resumes safely across retries (`"resumable"`).
    Resumable,
    /// Stage whose irreversible effect cannot be compensated and must follow all compensable stages (`"terminal"`).
    Terminal,
}

/// Closed plan-document section identifier classifying malformed configuration structure refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConfigurationSectionKind {
    /// Plan document root JSON object (`"root_object"`).
    RootObject,
    /// Plan document schema-version header (`"schema_version"`).
    SchemaVersion,
    /// Top-level `stages` collection (`"stages"`).
    Stages,
    /// Individual stage declaration entry (`"stage_entry"`).
    StageEntry,
    /// Stage parameter mapping (`"stage_parameters"`).
    StageParameters,
    /// Top-level `edges` collection (`"edges"`).
    Edges,
    /// Individual DAG edge entry (`"edge_entry"`).
    EdgeEntry,
    /// Member settings section (`"member_settings"`).
    MemberSettings,
}

/// Closed pre-fold service-declaration read refusal classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceDeclarationRefusalKind {
    /// Opening or running the pre-fold service read session failed (`"read_session_failed"`).
    ReadSessionFailed,
    /// Reading capabilities from the service failed (`"capability_read_failed"`).
    CapabilityReadFailed,
    /// Service declaration could not be retrieved or was temporarily unavailable (`"declaration_unavailable"`).
    DeclarationUnavailable,
    /// Required pre-fold service declaration was absent for the configured family (`"missing_service_declaration"`).
    MissingServiceDeclaration,
}

/// Closed classification naming which handler is missing on a compensable stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MissingCompensableHandlerKind {
    /// Reverse-topological compensation handler is unwired (`"compensation"`).
    Compensation,
    /// Post-refusal-window finalizer handler is unwired (`"finalizer"`).
    Finalizer,
    /// Both compensation and finalizer handlers are unwired (`"compensation_and_finalizer"`).
    CompensationAndFinalizer,
}

/// Constructor parameters for [`StageId::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageIdConstructorParams {
    /// Candidate canonical stage identifier string (`1..=MAX_STAGE_ID_BYTE_LENGTH`).
    pub raw: String,
}

/// Validated non-empty bounded workflow stage identifier.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, SI-10@v2, BRANCH-STAGE-ID-VALID, BRANCH-STAGE-ID-AS-STR, BRANCH-STAGE-ID-DISPLAY
/// // Contract: StageId::try_new admits valid bounded stage identifiers and exposes identical as_str and Display output.
/// // Arrange: StageIdConstructorParams with "stage_01-claim".
/// // Act: construct StageId via try_new and read as_str() and to_string().
/// // Assert: both as_str() and Display output equal "stage_01-claim".
/// use plan_orchestrator::error::{ErrorPrimitiveValidationError, StageId, StageIdConstructorParams};
///
/// // Arrange
/// let params = StageIdConstructorParams {
///     raw: "stage_01-claim".to_owned(),
/// };
///
/// // Act
/// let stage_id = StageId::try_new(params)?;
/// let slice = stage_id.as_str();
/// let display = stage_id.to_string();
///
/// // Assert
/// assert_eq!(slice, "stage_01-claim");
/// assert_eq!(display, "stage_01-claim");
/// # Ok::<(), ErrorPrimitiveValidationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageId {
    pub(super) raw: String,
}

/// Two-arm constructor return type for [`StageId::try_new`].
pub type StageIdReturn = Result<StageId, ErrorPrimitiveValidationError>;

/// Constructor parameters for [`SlotName::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotNameConstructorParams {
    /// Candidate canonical slot name string (`1..=MAX_SLOT_NAME_BYTE_LENGTH`).
    pub raw: String,
}

/// Validated non-empty bounded canonical input or output slot identifier.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, SI-10@v2, BRANCH-SLOT-NAME-VALID, BRANCH-SLOT-NAME-AS-STR, BRANCH-SLOT-NAME-DISPLAY
/// // Contract: SlotName::try_new admits valid bounded snake-case slot names and exposes identical as_str and Display output.
/// // Arrange: SlotNameConstructorParams with "receipt_slot_0".
/// // Act: construct SlotName via try_new and read as_str() and to_string().
/// // Assert: both as_str() and Display output equal "receipt_slot_0".
/// use plan_orchestrator::error::{ErrorPrimitiveValidationError, SlotName, SlotNameConstructorParams};
///
/// // Arrange
/// let params = SlotNameConstructorParams {
///     raw: "receipt_slot_0".to_owned(),
/// };
///
/// // Act
/// let slot = SlotName::try_new(params)?;
/// let slice = slot.as_str();
/// let display = slot.to_string();
///
/// // Assert
/// assert_eq!(slice, "receipt_slot_0");
/// assert_eq!(display, "receipt_slot_0");
/// # Ok::<(), ErrorPrimitiveValidationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotName {
    pub(super) raw: String,
}

/// Two-arm constructor return type for [`SlotName::try_new`].
pub type SlotNameReturn = Result<SlotName, ErrorPrimitiveValidationError>;

/// Secret-free typed constructor-validation error across `plan-orchestrator/error` primitives and error constructors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorPrimitiveValidationError {
    /// Candidate [`StageId`] string was empty.
    EmptyStageId,
    /// Candidate [`StageId`] string exceeded [`MAX_STAGE_ID_BYTE_LENGTH`].
    StageIdExceedsMaximum {
        /// Observed byte length of the rejected stage identifier.
        actual_byte_length: usize,
        /// Declared maximum byte length ceiling.
        max_byte_length: usize,
    },
    /// Candidate [`StageId`] contained a disallowed byte at `byte_index`.
    InvalidStageIdByte {
        /// Zero-based byte offset of the lowest offending byte.
        byte_index: usize,
        /// Offending raw byte value.
        byte: u8,
    },
    /// Candidate [`SlotName`] string was empty.
    EmptySlotName,
    /// Candidate [`SlotName`] string exceeded [`MAX_SLOT_NAME_BYTE_LENGTH`].
    SlotNameExceedsMaximum {
        /// Observed byte length of the rejected slot name.
        actual_byte_length: usize,
        /// Declared maximum byte length ceiling.
        max_byte_length: usize,
    },
    /// Candidate [`SlotName`] contained a disallowed byte at `byte_index`.
    InvalidSlotNameByte {
        /// Zero-based byte offset of the lowest offending byte.
        byte_index: usize,
        /// Offending raw byte value.
        byte: u8,
    },
    /// Candidate family spelling matched no [`OrchestratorFamilyIdentifier`] canonical name.
    UnknownFamilySpelling {
        /// Byte length of the rejected candidate spelling (omits raw untrusted text).
        actual_byte_length: usize,
    },
    /// Document byte ceiling refusal declared a zero maximum byte ceiling.
    ZeroMaxByteLength,
    /// Document byte ceiling refusal reported an actual length not exceeding its ceiling.
    ActualByteLengthNotExceedingMaximum {
        /// Reported document byte length.
        actual_byte_length: usize,
        /// Declared maximum byte length ceiling.
        max_byte_length: usize,
    },
    /// [`super::ConfigurationRefusal::try_from_intake`] refused a `MemberSettings` detail lacking an opaque source.
    MemberSettingsSourceRequired,
    /// Declaration-graph or plan DAG cycle path was empty.
    EmptyCyclePath,
    /// Declaration-graph or plan DAG cycle path exceeded [`MAX_CYCLE_PATH_LENGTH`].
    CyclePathExceedsMaximum {
        /// Observed cycle path node count.
        actual_length: usize,
        /// Declared maximum cycle path node count.
        max_length: usize,
    },
    /// [`super::CompositionRefusal::try_from_fold_violation`] refused a `FamilyAcceptance` detail lacking an opaque acceptance source.
    AcceptanceSourceRequired,
    /// Run-level idempotency key carried a scope other than [`IdempotencyScopeKind::SagaRun`].
    InvalidRunIdempotencyScopeKind {
        /// Rejected idempotency scope kind.
        actual_scope_kind: IdempotencyScopeKind,
    },
    /// Compensation stage idempotency key carried a scope other than [`IdempotencyScopeKind::SagaCompensation`].
    InvalidCompensationIdempotencyScopeKind {
        /// Rejected idempotency scope kind.
        actual_scope_kind: IdempotencyScopeKind,
    },
    /// Compensation failure list exceeded [`MAX_COMPENSATION_FAILURE_COUNT`].
    CompensationFailuresExceedMaximum {
        /// Observed compensation failure count.
        actual_count: usize,
        /// Declared maximum compensation failure count.
        max_count: usize,
    },
    /// Recovered single-use input list exceeded [`MAX_RECOVERED_SINGLE_USE_INPUT_COUNT`].
    RecoveredInputsExceedMaximum {
        /// Observed recovered single-use input count.
        actual_count: usize,
        /// Declared maximum recovered single-use input count.
        max_count: usize,
    },
    /// [`OrchestratorFailureDisposition::ReplayedFailure`] forbids carrying any recovered single-use inputs.
    ReplayedFailureForbidsRecoveredInputs,
    /// [`OrchestratorFailureDisposition::ReplayedFailure`] requires an [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`].
    ObservedOutcomeRequiredForReplayedFailure,
    /// Non-replayed [`OrchestratorFailureDisposition`] forbids attaching an [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`].
    ObservedOutcomeForbiddenForDisposition {
        /// Live failure disposition that forbids an observed settlement outcome.
        disposition: OrchestratorFailureDisposition,
    },
    /// [`OrchestratorFailureDisposition`] forbids recovering single-use inputs originating at the triggering stage.
    TriggeringStageRecoveryForbidden {
        /// Failure disposition that forbids triggering-stage single-use recovery.
        disposition: OrchestratorFailureDisposition,
    },
}
