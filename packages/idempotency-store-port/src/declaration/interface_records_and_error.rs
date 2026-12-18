//! Additive-versioned data-only settlement outcome records, run-level saga progress records, store operation forms, holder plan parameters, and member declaration types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettlementOutcomeEnvelope, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};

use super::interface_identifiers::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, LeaseDurationBounds, RetentionAndLeasePolicy, RetentionBounds,
    SagaEscalationState, SagaRunLifecycleState, SagaStageProgressState,
};
use super::interface_slots_and_dedup::{
    InputFingerprintSlotForm, ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    SingleUseCustodySlotForm,
};

/// Constructor parameters for [`OutcomeOutputSlotDeclaration::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutcomeOutputSlotDeclarationConstructorParams {
    /// Zero-based canonical output slot index.
    pub slot_index: u16,
    /// Persistence encryption and single-use claim-once classification.
    pub custody_mode: OutputSlotCustodyMode,
    /// Required [`SingleUseCustodySlotForm`] when `custody_mode.is_single_use()` is `true`; `None` otherwise.
    pub single_use_custody_form: Option<SingleUseCustodySlotForm>,
}

/// Validated per-slot declaration pairing an [`OutputSlotCustodyMode`] with any single-use custody descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutcomeOutputSlotDeclaration {
    pub(super) slot_index: u16,
    pub(super) custody_mode: OutputSlotCustodyMode,
    pub(super) single_use_custody_form: Option<SingleUseCustodySlotForm>,
}

/// Closed two-arm schema classifying expected [`IdempotencyOutcomeRecord`] settlements without stored errors.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyOutcomeArmForm {
    /// Committed stage output product slots ordered by strictly ascending `slot_index` (`1..=MAX_SETTLED_OUTPUT_SLOTS`).
    OutputProducts {
        /// Ordered sequence of output slot declarations where custody/form pairings may repeat across distinct `slot_index` positions.
        output_slots: Vec<OutcomeOutputSlotDeclaration>,
    },
    /// Objective outside-service settlement fact observation (`None` admits any [`ObservedSettlementFactKind`]).
    ObservedSettlement {
        /// Optional single allowed [`ObservedSettlementFactKind`] constraint.
        allowed_fact_kind: Option<ObservedSettlementFactKind>,
    },
}

/// Constructor parameters for [`IdempotencyOutcomeRecordForm::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyOutcomeRecordFormConstructorParams {
    /// Minimum retained [`SettlementOutcomeRecordVersion`] accepted on replay.
    pub minimum_record_version: SettlementOutcomeRecordVersion,
    /// Expected data-only outcome arm schema.
    pub arm_form: IdempotencyOutcomeArmForm,
}

/// Closed form descriptor governing [`IdempotencyOutcomeRecord`] version and arm conformance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyOutcomeRecordForm {
    pub(super) minimum_record_version: SettlementOutcomeRecordVersion,
    pub(super) arm_form: IdempotencyOutcomeArmForm,
}

/// Constructor parameters for [`IdempotencyOutcomeRecord::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdempotencyOutcomeRecordConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] owning the settled stage record.
    pub namespace: IdempotencyNamespace,
    /// Stage, inner-call, compensation, or finalizer [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Recorded stage [`InputFingerprint`].
    pub input_fingerprint: InputFingerprint,
    /// Optional external-service deduplication identity recorded with the stage.
    pub deduplication_identity: Option<ServiceDeduplicationIdentity>,
    /// Additive-versioned lease-fenced [`SettlementOutcomeEnvelope`].
    pub envelope: SettlementOutcomeEnvelope,
    /// Output slot declarations aligned element-by-element with `OutputProducts` (empty on `ObservedSettlement`).
    pub output_slot_declarations: Vec<OutcomeOutputSlotDeclaration>,
}

/// Strictly data-only settled stage outcome record carrying output product encodings or observed service facts with zero stored errors, error codes, or raw secrets.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-OUTCOME-SLOT-VALID, BRANCH-OUTCOME-FORM-VALID, BRANCH-OUTCOME-RECORD-VALID-AND-FORM-MATCH@v2
/// // Contract: IdempotencyOutcomeRecord::try_new admits aligned data-only output product envelopes, projects namespaced_stage_key, and matches its declared IdempotencyOutcomeRecordForm.
/// // Arrange: validated stage key, InputFingerprint, SettledOutputSlot, OutcomeOutputSlotDeclaration, and IdempotencyOutcomeRecordForm.
/// // Act: construct IdempotencyOutcomeRecord via try_new, project namespaced_stage_key, and evaluate matches_form.
/// // Assert: outcome_kind equals OutputProducts, namespaced_stage_key carries stage_key, and matches_form returns true.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, OutputSlotCustodyMode,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettledOutputSlot, SettledOutputSlotConstructorParams,
///     SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
///     SettlementOutcomeKind, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyOutcomeArmForm,
///     IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
///     IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
///     OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
/// };
///
/// // Arrange
/// let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "stage.escrow.lock".to_owned(),
/// })?;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let input_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x33_u8; KEYED_DIGEST_BYTE_LENGTH] },
/// })?;
/// let slot_decl = OutcomeOutputSlotDeclaration::try_new(
///     OutcomeOutputSlotDeclarationConstructorParams {
///         slot_index: 0,
///         custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///         single_use_custody_form: None,
///     },
/// )?;
/// let envelope = SettlementOutcomeEnvelope::try_new(
///     SettlementOutcomeEnvelopeConstructorParams {
///         record_version: SettlementOutcomeRecordVersion::V1,
///         fencing_token: FencingToken::initial(),
///         settled_at_unix_millis: 1_700_000_001_000,
///         payload: SettlementOutcomePayload::OutputProducts {
///             slots: vec![SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
///                 slot_index: 0,
///                 custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///                 encoded_bytes: vec![0xCA, 0xFE],
///             })?],
///         },
///     },
/// )?;
/// let expected_form = IdempotencyOutcomeRecordForm::try_new(
///     IdempotencyOutcomeRecordFormConstructorParams {
///         minimum_record_version: SettlementOutcomeRecordVersion::V1,
///         arm_form: IdempotencyOutcomeArmForm::OutputProducts {
///             output_slots: vec![slot_decl],
///         },
///     },
/// )?;
///
/// // Act
/// let record = IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
///     namespace,
///     stage_key,
///     input_fingerprint,
///     deduplication_identity: None,
///     envelope,
///     output_slot_declarations: vec![slot_decl],
/// })?;
///
/// // Assert
/// assert_eq!(record.outcome_kind(), SettlementOutcomeKind::OutputProducts);
/// assert_eq!(record.namespaced_stage_key().stage_key(), stage_key);
/// assert!(record.matches_form(&expected_form));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdempotencyOutcomeRecord {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) envelope: SettlementOutcomeEnvelope,
    pub(super) output_slot_declarations: Vec<OutcomeOutputSlotDeclaration>,
}

/// Constructor parameters for [`SagaStageProgressEntry::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SagaStageProgressEntryConstructorParams {
    /// Topological DAG stage index (`0..` strictly ascending within [`SagaRunProgressRecord`]).
    pub topological_index: u16,
    /// Forward [`IdempotencyScopeKind::StageExecution`] key for the compensable stage.
    pub stage_key: StageIdempotencyKey,
    /// Derived [`IdempotencyScopeKind::SagaCompensation`] child key sharing `stage_key.correlation_id()`.
    pub compensation_key: Option<StageIdempotencyKey>,
    /// Derived [`IdempotencyScopeKind::SagaFinalizer`] child key sharing `stage_key.correlation_id()`.
    pub finalizer_key: Option<StageIdempotencyKey>,
    /// Current per-stage compensation or finalization progress state.
    pub progress_state: SagaStageProgressState,
}

/// Validated per-stage checkpoint entry inside a run-level [`SagaRunProgressRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SagaStageProgressEntry {
    pub(super) topological_index: u16,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) compensation_key: Option<StageIdempotencyKey>,
    pub(super) finalizer_key: Option<StageIdempotencyKey>,
    pub(super) progress_state: SagaStageProgressState,
}

/// Constructor parameters for [`SagaRunProgressRecord::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaRunProgressRecordConstructorParams {
    /// Additive durable schema version governing `saga_runs` decoding.
    pub record_version: SettlementOutcomeRecordVersion,
    /// Holder-scoped [`IdempotencyNamespace`] owning the saga run.
    pub namespace: IdempotencyNamespace,
    /// Top-level [`IdempotencyScopeKind::SagaRun`] idempotency key.
    pub run_key: StageIdempotencyKey,
    /// Authoritative monotonic [`FencingToken`] fencing checkpoint updates.
    pub fencing_token: FencingToken,
    /// Checkpoint Unix timestamp in milliseconds (`>= run_key.issued_at_unix_millis()`).
    pub updated_at_unix_millis: u64,
    /// Current run-level saga lifecycle state.
    pub lifecycle_state: SagaRunLifecycleState,
    /// Current operator escalation state (`!= Clear` whenever unresolvable).
    pub escalation_state: SagaEscalationState,
    /// Ordered compensable stage checkpoints (`0..=MAX_SAGA_STAGE_PROGRESS_ENTRIES`, strictly ascending `topological_index`).
    pub compensable_stages: Vec<SagaStageProgressEntry>,
}

/// Validated run-level `saga_runs` durable checkpoint record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaRunProgressRecord {
    pub(super) record_version: SettlementOutcomeRecordVersion,
    pub(super) namespace: IdempotencyNamespace,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) updated_at_unix_millis: u64,
    pub(super) lifecycle_state: SagaRunLifecycleState,
    pub(super) escalation_state: SagaEscalationState,
    pub(super) compensable_stages: Vec<SagaStageProgressEntry>,
}

/// Closed input form descriptor classifying each idempotency-store operation without reading payload bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreInputForm {
    /// Stage lease acquisition or settled replay input form targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    AcquireStageLease {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Positional input fingerprint slot descriptors (`0..slot_count` where identical slot forms may repeat across positions).
        fingerprint_slots: Vec<InputFingerprintSlotForm>,
        /// Positional single-use input custody slot descriptors (`0..slot_count` where identical slot forms may repeat across positions).
        custody_slots: Vec<SingleUseCustodySlotForm>,
        /// Optional external-service deduplication form descriptor.
        deduplication_form: Option<ServiceDeduplicationForm>,
        /// Expected settlement outcome record form descriptor.
        expected_outcome_form: IdempotencyOutcomeRecordForm,
    },
    /// Key-only in-flight stage reclamation or settled replay input form targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    ResumeStageByKey {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Positional custodied single-use input slot descriptors (`0..slot_count`).
        custodied_input_slots: Vec<SingleUseCustodySlotForm>,
        /// Expected settlement outcome record form descriptor.
        expected_outcome_form: IdempotencyOutcomeRecordForm,
    },
    /// Active lease renewal input form targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    RenewStageLease {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Fenced stage outcome settlement input form targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    SettleStageOutcome {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Additive settlement outcome record version.
        record_version: SettlementOutcomeRecordVersion,
        /// Settled data-only outcome record form descriptor.
        outcome_form: IdempotencyOutcomeRecordForm,
        /// Optional observed outside-service settlement fact classification (`None` on `OutputProducts`).
        observed_fact_kind: Option<ObservedSettlementFactKind>,
    },
    /// Claim-once single-use settled output delivery input form targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    ClaimSingleUseOutputs {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Positional claimed single-use output slot descriptors (`1..=MAX_SINGLE_USE_CUSTODY_SLOTS`).
        claimed_output_slots: Vec<SingleUseCustodySlotForm>,
    },
    /// Run-level saga checkpoint input form targeting [`IdempotencyRecordTableKind::SagaRuns`].
    CheckpointSagaRun {
        /// Run-level idempotency scope kind (`IdempotencyScopeKind::SagaRun`).
        scope_kind: IdempotencyScopeKind,
        /// Additive checkpoint schema version.
        record_version: SettlementOutcomeRecordVersion,
        /// Declared compensable stage count (`0..=MAX_SAGA_STAGE_PROGRESS_ENTRIES`).
        compensable_stage_count: u16,
    },
    /// Bounded lapsed-record discovery input form targeting `table_kind`.
    ListLapsedRecords {
        /// Target durable record table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Maximum records returned per call (`1..=MAX_SCAN_BATCH_RECORDS`).
        max_records: u16,
    },
    /// Bounded retention-expired settled-record purge input form targeting `table_kind`.
    PurgeExpiredRecords {
        /// Target durable record table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Maximum records purged per call (`1..=MAX_SCAN_BATCH_RECORDS`).
        max_records: u16,
    },
}

/// Closed output form descriptor computed deterministically from declarations, holder plan parameters, and input descriptors without reading payload bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreOutputForm {
    /// Emitted stage lease grant or settled replay output form bound to `namespace`.
    StageLeaseOrReplay {
        /// Holder-scoped namespace owning the stage lease or replay.
        namespace: IdempotencyNamespace,
        /// Admitted stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Positional custodied single-use input slot descriptors.
        custody_slots: Vec<SingleUseCustodySlotForm>,
        /// Admitted expected settlement outcome record form.
        expected_outcome_form: IdempotencyOutcomeRecordForm,
    },
    /// Emitted reclaimed in-flight stage lease or settled replay output form bound to `namespace`.
    StageResumedOrReplay {
        /// Holder-scoped namespace owning the resumed stage record.
        namespace: IdempotencyNamespace,
        /// Admitted stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Positional custodied single-use input slot descriptors.
        custodied_input_slots: Vec<SingleUseCustodySlotForm>,
        /// Admitted expected settlement outcome record form.
        expected_outcome_form: IdempotencyOutcomeRecordForm,
    },
    /// Emitted stage lease renewal confirmation output form bound to `namespace`.
    StageLeaseRenewed {
        /// Holder-scoped namespace owning the renewed stage lease.
        namespace: IdempotencyNamespace,
        /// Admitted stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Emitted stage outcome settlement confirmation output form bound to `namespace`.
    StageOutcomeSettled {
        /// Holder-scoped namespace owning the settled stage outcome.
        namespace: IdempotencyNamespace,
        /// Admitted stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Admitted settlement outcome record version.
        record_version: SettlementOutcomeRecordVersion,
        /// Admitted data-only settlement outcome record form.
        outcome_form: IdempotencyOutcomeRecordForm,
    },
    /// Emitted claim-once single-use output delivery form bound to `namespace`.
    SingleUseOutputsClaimed {
        /// Holder-scoped namespace owning the claimed single-use outputs.
        namespace: IdempotencyNamespace,
        /// Admitted stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Positional claimed single-use output slot descriptors.
        claimed_output_slots: Vec<SingleUseCustodySlotForm>,
    },
    /// Emitted run-level saga checkpoint confirmation output form bound to `namespace`.
    SagaRunCheckpointed {
        /// Holder-scoped namespace owning the checkpointed saga run.
        namespace: IdempotencyNamespace,
        /// Admitted run-level scope kind (`IdempotencyScopeKind::SagaRun`).
        scope_kind: IdempotencyScopeKind,
        /// Admitted checkpoint schema version.
        record_version: SettlementOutcomeRecordVersion,
        /// Admitted compensable stage count ceiling.
        compensable_stage_count: u16,
    },
    /// Emitted bounded lapsed-record batch summary output form bound to `namespace` and `table_kind`.
    LapsedRecordsListed {
        /// Holder-scoped namespace confining the lapsed-record scan.
        namespace: IdempotencyNamespace,
        /// Scanned durable table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Admitted per-call record batch bound.
        max_records: u16,
    },
    /// Emitted bounded expired-record purge summary output form bound to `namespace` and `table_kind`.
    ExpiredRecordsPurged {
        /// Holder-scoped namespace confining the retention purge.
        namespace: IdempotencyNamespace,
        /// Purged durable table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Admitted per-call record batch bound.
        max_records: u16,
    },
}

/// Constructor parameters for [`IdempotencyStorePlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStorePlanParamsConstructorParams {
    /// Validated least-authority holder namespace.
    pub namespace: IdempotencyNamespace,
    /// Validated holder lease and retention timing policy.
    pub timing_policy: RetentionAndLeasePolicy,
    /// Non-empty ordered set of durable tables granted to this holder.
    pub admitted_tables: BTreeSet<IdempotencyRecordTableKind>,
    /// Non-empty ordered set of store operations granted to this holder.
    pub admitted_operations: BTreeSet<IdempotencyStoreOperationKind>,
}

/// Validated least-authority holder plan parameters scoping namespace, timing windows, tables, and operations.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStorePlanParams {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) timing_policy: RetentionAndLeasePolicy,
    pub(super) admitted_tables: BTreeSet<IdempotencyRecordTableKind>,
    pub(super) admitted_operations: BTreeSet<IdempotencyStoreOperationKind>,
}

/// Constructor parameters for [`IdempotencyStoreDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreDeclarationConstructorParams {
    /// Selectable store adapter member identifier.
    pub identifier: IdempotencyStoreIdentifier,
    /// Non-empty ordered set of durable tables supported by the member.
    pub supported_tables: BTreeSet<IdempotencyRecordTableKind>,
    /// Non-empty ordered set of store operations supported by the member.
    pub supported_operations: BTreeSet<IdempotencyStoreOperationKind>,
    /// Non-empty ordered set of retained outcome record versions readable and writable by the member.
    pub supported_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
    /// Validated lease-duration window supported by the member.
    pub lease_duration_bounds: LeaseDurationBounds,
    /// Validated retention-duration window supported by the member (`max_millis >= lease_duration_bounds.min_millis`).
    pub retention_bounds: RetentionBounds,
    /// Maximum input fingerprint slots per stage record (`1..=MAX_INPUT_FINGERPRINT_SLOTS`).
    pub max_fingerprint_slots: usize,
    /// Maximum single-use input or claim-once output custody slots per stage record (`1..=MAX_SINGLE_USE_CUSTODY_SLOTS`).
    pub max_single_use_custody_slots: usize,
    /// Maximum compensable stages per `saga_runs` checkpoint (`1..=64`).
    pub max_saga_compensable_stages: u16,
    /// Maximum records returned or purged per scan batch (`1..=MAX_SCAN_BATCH_RECORDS`).
    pub max_scan_batch_records: u16,
    /// Whether the member enforces authenticated at-rest encryption on secret-bearing custody slots (must be `true`).
    pub enforces_at_rest_secret_encryption: bool,
    /// Whether the member can raise post-admission runtime failures across process boundaries.
    pub can_raise_post_admission_failure: bool,
}

/// Validated durable idempotency-store adapter capability and bound declaration consumed by pre-run DAG acceptance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreDeclaration {
    pub(super) identifier: IdempotencyStoreIdentifier,
    pub(super) supported_tables: BTreeSet<IdempotencyRecordTableKind>,
    pub(super) supported_operations: BTreeSet<IdempotencyStoreOperationKind>,
    pub(super) supported_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
    pub(super) lease_duration_bounds: LeaseDurationBounds,
    pub(super) retention_bounds: RetentionBounds,
    pub(super) max_fingerprint_slots: usize,
    pub(super) max_single_use_custody_slots: usize,
    pub(super) max_saga_compensable_stages: u16,
    pub(super) max_scan_batch_records: u16,
    pub(super) enforces_at_rest_secret_encryption: bool,
    pub(super) can_raise_post_admission_failure: bool,
}
