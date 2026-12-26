//! Public constants, collaborator and return aliases, composition-root constructor parameters, holder-scoped [`RedbIdempotencyStoreAdapter`] struct, and internal coordinator/storage types for [`super`].

use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;
use std::task::Waker;

use at_rest_cipher_port::call::AtRestCipherCallDeps;
use at_rest_cipher_port::declaration::{AtRestCipherDeclaration, AtRestCiphertextProduct};
use clock_port::call::CallClockDeps;
use filesystem_port::declaration::FilesystemDeclaration;
use filesystem_port::port::{IFilesystemPort, ScopedRelativePath};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm,
    IdempotencyStoreOutputForm, InFlightSagaLease, InFlightStageLease, InputFingerprintRecord,
    SagaRunProgressRecord, ServiceDeduplicationIdentity, SingleUseCustodySlot,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{IdempotencyStoreError, OperationScopedReceiptSlot};
use idempotency_store_port::port::{
    CustodyCommitConfirmation, SettledOutputSlotClaimEntry, SettledStageReplay,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::RedbIdempotencyStoreDeclaration;
use crate::error::{RedbIdempotencyStoreError, RedbStorageFailureKind, RedbTypedFailureCause};

/// Leading holder-scoped directory segment anchoring every `redb` store image beneath `JobAndIdempotencyStore` (`"stores"`).
pub const REDB_STORE_DIRECTORY_SEGMENT: &str = "stores";

/// Canonical filename suffix appended to each validated holder `IdempotencyNamespace` (`".redb"`).
pub const REDB_STORE_FILE_SUFFIX: &str = ".redb";

/// Explicit additive binary framing version byte prefixed ahead of every stored `redb` stage or saga row (`1_u8`).
pub const REDB_STORED_RECORD_FORMAT_VERSION: u8 = 1_u8;

/// Canonical `tracing` span name wrapping every [`idempotency_store_port::port::IIdempotencyStorePort::invoke`] future (`"adapter_idempotency_store_redb.invoke"`).
pub const REDB_ADAPTER_INVOKE_SPAN_NAME: &str = "adapter_idempotency_store_redb.invoke";

/// Private `redb` table name storing in-flight stage leases, single-use custody envelopes, and settled data-only outcome records.
pub(super) const STAGE_LEASES_AND_OUTCOMES_TABLE_NAME: &str = "stage_leases_and_outcomes";

/// Private `redb` table name storing run-level `saga_runs` progress checkpoints.
pub(super) const SAGA_RUNS_TABLE_NAME: &str = "saga_runs";

/// Canonical byte length of a big-endian framed `StageIdempotencyKey` (`1 + 32 + 64 + 8 = 105`).
pub(super) const CANONICAL_STAGE_KEY_BYTES: usize = 105_usize;

/// Uniquely owned dynamically dispatchable [`IFilesystemPort`] collaborator handle borrowed per call alongside [`FilesystemDeclaration`].
pub type OwnedFilesystemPort = Box<dyn IFilesystemPort>;

/// Direct two-arm return alias for [`RedbIdempotencyStoreAdapter::try_new`] boxing the `240`-byte [`RedbIdempotencyStoreError`] cleanly below `clippy::result_large_err`.
pub type RedbIdempotencyStoreAdapterReturn =
    Result<RedbIdempotencyStoreAdapter, Box<RedbIdempotencyStoreError>>;

/// Package-private two-arm unit return alias carrying [`RedbTypedFailureCause`].
pub(super) type InnerCauseUnitReturn = Result<(), RedbTypedFailureCause>;

/// Package-private two-arm millisecond timestamp return alias carrying [`RedbTypedFailureCause`].
pub(super) type InnerCauseU64Return = Result<u64, RedbTypedFailureCause>;

/// Package-private two-arm optional-bytes return alias carrying [`RedbTypedFailureCause`].
pub(super) type InnerCauseOptionBytesReturn = Result<Option<Vec<u8>>, RedbTypedFailureCause>;

/// Package-private two-arm snapshot-bytes return alias carrying [`RedbTypedFailureCause`].
pub(super) type InnerCauseBytesReturn = Result<Vec<u8>, RedbTypedFailureCause>;

/// Package-private two-arm byte-buffer framing return alias carrying confined [`RedbStorageFailureKind`].
pub(super) type AdapterBytesReturn = Result<Vec<u8>, RedbStorageFailureKind>;

/// Package-private two-arm database open/create return alias carrying confined [`RedbStorageFailureKind`].
pub(super) type AdapterReadOnlyDatabaseReturn =
    Result<redb::ReadOnlyDatabase, RedbStorageFailureKind>;

/// Package-private two-arm custody-slot reconstruction return alias carrying [`IdempotencyStoreError`].
pub(super) type AdapterCustodySlotReturn = Result<SingleUseCustodySlot, IdempotencyStoreError>;

/// Package-private two-arm custody-slot batch reconstruction return alias carrying [`IdempotencyStoreError`].
pub(super) type AdapterCustodySlotsReturn =
    Result<Vec<SingleUseCustodySlot>, IdempotencyStoreError>;

/// Package-private two-arm pre-custody intake receipt check return alias.
pub(super) type AdapterEnvelopeCheckReturn = Result<(), OperationScopedReceiptSlot>;

/// Package-private two-arm intake acceptance output-form return alias.
pub(super) type AdapterOutputFormReturn =
    Result<IdempotencyStoreOutputForm, OperationScopedReceiptSlot>;

/// Package-private two-arm pre-commit custody seal batch return alias.
pub(super) type AdapterSealedBatchReturn = Result<SealedCustodyBatch, IdempotencyStoreError>;

/// Package-private two-arm settled stage replay return alias.
pub(super) type AdapterSettledReplayReturn = Result<SettledStageReplay, IdempotencyStoreError>;

/// Package-private two-arm decoded stage row return alias carrying confined [`RedbStorageFailureKind`].
pub(super) type AdapterStoredStageReturn = Result<StoredStageRow, RedbStorageFailureKind>;

/// Package-private two-arm decoded saga row return alias carrying confined [`RedbStorageFailureKind`].
pub(super) type AdapterStoredSagaReturn = Result<StoredSagaRow, RedbStorageFailureKind>;

/// Composition-root constructor parameter object binding a holder-scoped [`RedbIdempotencyStoreDeclaration`], [`PrincipalId`], and fixed inner `clock-port`, `filesystem-port`, and `at-rest-cipher-port` collaborators (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct RedbIdempotencyStoreAdapterConstructorParams {
    /// Holder-scoped least-authority member declaration (must carry `RedbDeclarationScopeKind::HolderScoped`).
    pub declaration: RedbIdempotencyStoreDeclaration,
    /// Validated holder principal selecting `EvmBytes20` versus `ProtocolBytes64` at-rest cipher associated-data contexts.
    pub holder_principal: PrincipalId,
    /// Inner `clock-port` family call dependencies carrying `ClockIdentifier::OsClock`.
    pub clock_deps: CallClockDeps,
    /// Pre-fold inner `filesystem-port` declaration confining `JobAndIdempotencyStore` access.
    pub filesystem_declaration: FilesystemDeclaration,
    /// Uniquely owned inner `filesystem-port` handle.
    pub filesystem_port: OwnedFilesystemPort,
    /// Pre-fold inner `at-rest-cipher-port` declaration verifying `Aes256Gcm` custody bounds.
    pub at_rest_cipher_declaration: AtRestCipherDeclaration,
    /// Inner `at-rest-cipher-port` family call dependencies carrying `AtRestCipherIdentifier::Aes256Gcm`.
    pub at_rest_cipher_deps: AtRestCipherCallDeps,
}

impl fmt::Debug for RedbIdempotencyStoreAdapterConstructorParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedbIdempotencyStoreAdapterConstructorParams")
            .field("declaration", &self.declaration)
            .field(
                "holder_principal_form",
                &self.holder_principal.form_descriptor(),
            )
            .field("filesystem_declaration", &self.filesystem_declaration)
            .field(
                "at_rest_cipher_declaration",
                &self.at_rest_cipher_declaration,
            )
            .finish()
    }
}

/// Internal synchronous wait-queue and committed snapshot state guarded strictly outside `.await` points.
pub(super) struct CoordinatorState {
    pub(super) locked: bool,
    pub(super) next_waiter_id: u64,
    pub(super) waiters: VecDeque<(u64, Waker)>,
    pub(super) committed_snapshot: Option<Vec<u8>>,
    pub(super) next_fs_fencing_sequence: u64,
}

/// Private single-owning cancel-safe coordinator serializing store mutations without holding a mutex guard across `.await`.
pub(super) struct StoreCoordinator {
    pub(super) state: Mutex<CoordinatorState>,
}

/// Private persisted custody slot storage representation keeping secret slots strictly as authenticated [`AtRestCiphertextProduct`]s (`CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StoredCustodyPayload {
    /// Authenticated at-rest AEAD ciphertext product (`AtRestEncryptedViaAes256Gcm`).
    AtRestEncrypted(AtRestCiphertextProduct),
    /// Canonical non-secret single-use public bytes (`CanonicalPublicBytes`).
    CanonicalPublic(Vec<u8>),
}

/// Private persisted single-use custody slot row entry stored inside `stage_leases_and_outcomes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StoredCustodySlot {
    pub(super) slot_index: u16,
    pub(super) slot_form: SingleUseCustodySlotForm,
    pub(super) payload: StoredCustodyPayload,
}

/// Private pre-commit sealed custody batch paired with commit confirmations.
pub(super) struct SealedCustodyBatch {
    pub(super) stored_slots: Vec<StoredCustodySlot>,
    pub(super) confirmations: Vec<CustodyCommitConfirmation>,
}

/// Private persisted in-flight stage lease row inside `stage_leases_and_outcomes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StoredInFlightStageRow {
    pub(super) lease: InFlightStageLease,
    pub(super) input_fingerprint: InputFingerprintRecord,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) custody_slots: Vec<StoredCustodySlot>,
}

/// Private persisted settled stage outcome row inside `stage_leases_and_outcomes` carrying strictly data-only records (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StoredSettledStageRow {
    pub(super) outcome_record: IdempotencyOutcomeRecord,
    pub(super) retention_expires_at_unix_millis: u64,
    pub(super) output_slot_statuses: Vec<SettledOutputSlotClaimEntry>,
    pub(super) unclaimed_output_slots: Vec<StoredCustodySlot>,
    pub(super) encrypted_multi_use_slot_count: u32,
}

/// Private closed row sum stored in `stage_leases_and_outcomes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StoredStageRow {
    /// Unsettled lease row with optional encrypted/public single-use input custody.
    InFlight(Box<StoredInFlightStageRow>),
    /// Settled data-only outcome row with claim-once output statuses and remaining unclaimed custody.
    Settled(Box<StoredSettledStageRow>),
}

/// Private closed row sum stored in `saga_runs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StoredSagaRow {
    /// Unsettled run-level saga checkpoint with active lease expiry.
    InFlight(Box<InFlightSagaLease>),
    /// Terminal (`Completed` or `CompensatedAborted`) run-level saga checkpoint with retention expiry.
    Terminal {
        /// Persisted terminal [`SagaRunProgressRecord`].
        progress_record: Box<SagaRunProgressRecord>,
        /// Durable retention expiry deadline in Unix milliseconds.
        retention_expires_at_unix_millis: u64,
    },
}

/// Holder-scoped embedded `redb` durable idempotency and saga-custody [`idempotency_store_port::port::IIdempotencyStorePort`] process-boundary adapter (`XA-03`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, CR-07@v3, XA-10@v3, BRANCH-TRY-NEW-VALID-ACCESSORS-AND-DEBUG, BRANCH-ACQUIRE-FRESH-OR-LAPSED-ZERO-CUSTODY-GRANTED@v2, BRANCH-SETTLE-OUTPUT-PRODUCTS-OR-OBSERVED-SETTLEMENT@v2, BRANCH-CLAIM-SINGLE-USE-OUTPUTS-GRANTED-OR-REFUSED@v2
/// // Contract: RedbIdempotencyStoreAdapter constructs cleanly from a HolderScoped declaration and inner ports, renders secret-free Debug diagnostics, and executes AcquireStageLease -> SettleStageOutcome -> ClaimSingleUseOutputs end-to-end through IIdempotencyStorePort.
/// // Arrange: stateful test-support ClockPortSubstitute, FilesystemPortSubstitute, and InMemoryAtRestCipherPort wired into RedbIdempotencyStoreAdapter::try_new, plus a StageExecution key and encrypted single-use output slot.
/// // Act: construct RedbIdempotencyStoreAdapter, inspect declaration(), holder_principal(), and Debug output, then acquire, settle, and claim single-use outputs on a current-thread executor.
/// // Assert: Debug omits port internals, LeaseGranted issues FencingToken::initial(), StageOutcomeSettled records OutputProducts, and ClaimSingleUseOutputs delivers the IssuanceSecret once.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use adapter_idempotency_store_redb::adapter::{
///     RedbIdempotencyStoreAdapter, RedbIdempotencyStoreAdapterConstructorParams,
/// };
/// use adapter_idempotency_store_redb::declaration::{
///     DeclareRedbIdempotencyStoreDeps, DeclareRedbIdempotencyStoreParams,
///     DeclareRedbIdempotencyStorePayload, REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
///     REDB_STORE_MAX_RELATIVE_PATH_DEPTH, declare_redb_idempotency_store,
/// };
/// use adapter_idempotency_store_redb::settings::{
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_LEASE_DURATION_MILLIS,
///     DEFAULT_MAX_LEASE_DURATION_MILLIS, DEFAULT_MAX_RETENTION_DURATION_MILLIS,
///     DEFAULT_MIN_LEASE_DURATION_MILLIS, DEFAULT_MIN_RETENTION_DURATION_MILLIS,
///     DEFAULT_RETENTION_DURATION_MILLIS, DEFAULT_SCAN_BATCH_RECORDS,
///     RedbIdempotencyStoreSettings, RedbIdempotencyStoreSettingsConstructorParams,
/// };
/// use at_rest_cipher_port::call::{AtRestCipherCallDeps, SharedAtRestCipherPort};
/// use at_rest_cipher_port::declaration::{
///     AtRestCanonicalDeclarationParams, AtRestCipherDeclaration, AtRestCipherIdentifier,
/// };
/// use at_rest_cipher_port::port_substitute::{
///     InMemoryAtRestCipherPortConstructorParamsOverrides, build_in_memory_at_rest_cipher_port,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
///     SettledOutputSlotConstructorParamsOverrides, SettlementOutcomeEnvelopeConstructorParamsOverrides,
///     SettlementOutcomePayload, SettlementOutcomeRecordVersion,
///     StageIdempotencyKeyConstructorParamsOverrides, build_settled_output_slot,
///     build_settlement_outcome_envelope, build_stage_idempotency_key,
/// };
/// use clock_port::call::{CallClockDeps, WiredClockMember};
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
///     ClockRequestForm,
/// };
/// use clock_port::port_substitute::{
///     ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
/// };
/// use filesystem_port::declaration::{
///     AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
///     FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationParams,
///     FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
///     FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
///     FilesystemPathFormDescriptor, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::port_substitute::{
///     FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
/// };
/// use idempotency_store_port::declaration::{
///     CustodyEligibleProtocolProduct, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyOutcomeRecordConstructorParamsOverrides, IdempotencyOutcomeRecordForm,
///     IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
///     LeaseDurationBounds, LeaseDurationBoundsConstructorParams, OutcomeOutputSlotDeclaration,
///     ProtocolProductCustodySlotParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams, RetentionBounds, RetentionBoundsConstructorParams,
///     SingleOutputOutcomeFormParams, SingleUseCustodySlot, SingleUseCustodySlotForm,
///     ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, build_idempotency_outcome_record,
///     build_input_fingerprint_record,
/// };
/// use idempotency_store_port::port::{
///     AcquireStageLeaseRequest, ClaimSingleUseOutputsRequest, IIdempotencyStorePort,
///     IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
///     IdempotencyStorePortParams, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
/// };
/// use protocol_products::credential_forms::{
///     IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
///     build_issuance_secret_product,
/// };
/// use protocol_products::deployment_identity::build_principal_id;
///
/// // Arrange
/// let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "doc.holder.stage".to_owned(),
/// })?;
/// let settings = RedbIdempotencyStoreSettings::try_new(RedbIdempotencyStoreSettingsConstructorParams {
///     namespace: namespace.clone(),
///     admitted_tables: BTreeSet::from(IdempotencyRecordTableKind::ALL),
///     admitted_operations: BTreeSet::from(IdempotencyStoreOperationKind::ALL),
///     lease_duration_bounds: LeaseDurationBounds::try_new(LeaseDurationBoundsConstructorParams {
///         min_millis: DEFAULT_MIN_LEASE_DURATION_MILLIS,
///         max_millis: DEFAULT_MAX_LEASE_DURATION_MILLIS,
///     })?,
///     retention_bounds: RetentionBounds::try_new(RetentionBoundsConstructorParams {
///         min_millis: DEFAULT_MIN_RETENTION_DURATION_MILLIS,
///         max_millis: DEFAULT_MAX_RETENTION_DURATION_MILLIS,
///     })?,
///     default_timing_policy: RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: DEFAULT_LEASE_DURATION_MILLIS,
///         retention_duration_millis: DEFAULT_RETENTION_DURATION_MILLIS,
///     })?,
///     call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
///     max_scan_batch_records: DEFAULT_SCAN_BATCH_RECORDS,
/// })?;
/// let declaration = declare_redb_idempotency_store(
///     &DeclareRedbIdempotencyStoreDeps {},
///     DeclareRedbIdempotencyStoreParams {},
///     DeclareRedbIdempotencyStorePayload::HolderScoped(settings),
/// )?;
/// let holder_principal = build_principal_id(Default::default());
/// let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     accepted_request_forms: BTreeSet::from([ClockRequestForm::WallClockSample, ClockRequestForm::MonotonicSample]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })?;
/// let clock_port = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
///     declaration: Some(clock_decl.clone()),
///     ..Default::default()
/// });
/// let fs_write = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
///     holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
///     target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
///     replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
///     payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
///     optional_single_use_input: None,
///     required_merkle_root_form: None,
///     settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
///     max_payload_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
/// })?;
/// let fs_fin = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
///     finality_mode: FilesystemFinalityMode::Resumable,
///     compensable_wiring: None,
///     crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     can_refuse_after_admission: true,
///     refusal_can_follow_effect: false,
/// })?;
/// let fs_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
///     identifier: FilesystemIdentifier::Os,
///     holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
///     admitted_operations: BTreeSet::from([
///         FilesystemOperationKind::EnsureScopedDirectory,
///         FilesystemOperationKind::ReadCommittedEntry,
///         FilesystemOperationKind::AtomicTempThenRenameWrite,
///         FilesystemOperationKind::RemoveScopedEntry,
///     ]),
///     admitted_path_forms: BTreeSet::from([
///         FilesystemPathFormDescriptor::RootDirectory { holder_scope: FilesystemHolderScope::JobAndIdempotencyStore, includes_same_volume_staging_dir: true },
///         FilesystemPathFormDescriptor::NamedRelativeEntry { holder_scope: FilesystemHolderScope::JobAndIdempotencyStore, max_relative_depth: REDB_STORE_MAX_RELATIVE_PATH_DEPTH },
///         FilesystemPathFormDescriptor::SameVolumeStagingTemp { holder_scope: FilesystemHolderScope::JobAndIdempotencyStore, scope_kind: IdempotencyScopeKind::StageExecution },
///         FilesystemPathFormDescriptor::SameVolumeStagingTemp { holder_scope: FilesystemHolderScope::JobAndIdempotencyStore, scope_kind: IdempotencyScopeKind::InnerFamilyCall },
///         FilesystemPathFormDescriptor::SameVolumeStagingTemp { holder_scope: FilesystemHolderScope::JobAndIdempotencyStore, scope_kind: IdempotencyScopeKind::SagaCompensation },
///         FilesystemPathFormDescriptor::SameVolumeStagingTemp { holder_scope: FilesystemHolderScope::JobAndIdempotencyStore, scope_kind: IdempotencyScopeKind::SagaFinalizer },
///     ]),
///     admitted_permission_forms: BTreeSet::from([
///         PrincipalPermissionFormDescriptor::DirectoryExclusive,
///         PrincipalPermissionFormDescriptor::FileReadWrite,
///     ]),
///     admitted_atomic_write_forms: BTreeSet::from([fs_write]),
///     admitted_single_use_forms: BTreeSet::new(),
///     admitted_finality_declarations: BTreeSet::from([fs_fin]),
///     max_supported_io_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
///     max_supported_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
/// })?;
/// let fs_port = build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
///     declaration: Some(fs_decl.clone()),
///     ..Default::default()
/// });
/// let cipher_decl = AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
///     identifier: AtRestCipherIdentifier::Aes256Gcm,
/// });
/// let cipher_port: SharedAtRestCipherPort = Arc::new(build_in_memory_at_rest_cipher_port(
///     InMemoryAtRestCipherPortConstructorParamsOverrides {
///         declaration: Some(cipher_decl.clone()),
///         ..Default::default()
///     },
/// ));
/// let plan_params = declaration.holder_plan_params().expect("plan_params").clone();
///
/// // Act
/// let adapter = RedbIdempotencyStoreAdapter::try_new(RedbIdempotencyStoreAdapterConstructorParams {
///     declaration: declaration.clone(),
///     holder_principal: holder_principal.clone(),
///     clock_deps: CallClockDeps { members: BTreeMap::from([(ClockIdentifier::OsClock, WiredClockMember { declaration: clock_decl, port: Box::new(clock_port) })]) },
///     filesystem_declaration: fs_decl,
///     filesystem_port: Box::new(fs_port),
///     at_rest_cipher_declaration: cipher_decl,
///     at_rest_cipher_deps: AtRestCipherCallDeps { members: BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, cipher_port)]) },
/// })?;
/// let debug_text = format!("{adapter:?}");
/// let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
///     scope_kind: Some(IdempotencyScopeKind::StageExecution),
///     issued_at_unix_millis: Some(1_700_000_000_000),
///     ..Default::default()
/// });
/// let fp_record = build_input_fingerprint_record(Default::default());
/// let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
///     slot_index: 0,
///     slot_kind: ValidOutcomeOutputSlotKind::IssuanceSecret(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
/// });
/// let outcome_form = IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
///     minimum_record_version: SettlementOutcomeRecordVersion::V1,
///     output_slot: slot_decl,
/// });
/// let rt = tokio::runtime::Builder::new_current_thread().build()?;
/// let (acquired, settled, claimed) = rt.block_on(async {
///     let acquired = adapter.invoke(
///         IdempotencyStorePortParams { plan_params: plan_params.clone() },
///         IdempotencyStorePayload {
///             input_form: IdempotencyStoreInputForm::AcquireStageLease {
///                 scope_kind: IdempotencyScopeKind::StageExecution,
///                 fingerprint_slots: fp_record.slot_forms(),
///                 custody_slots: Vec::new(),
///                 deduplication_form: None,
///                 expected_outcome_form: outcome_form.clone(),
///             },
///             input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
///                 stage_key,
///                 input_fingerprint: fp_record.clone(),
///                 single_use_custody_inputs: Vec::new(),
///                 deduplication_identity: None,
///                 expected_outcome_form: outcome_form.clone(),
///             })),
///         },
///     ).await?;
///     let out_slot = SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
///         slot_index: 0,
///         product: CustodyEligibleProtocolProduct::IssuanceSecret(build_issuance_secret_product(
///             IssuanceSecretProductConstructorParamsOverrides {
///                 form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
///                 view: None,
///             },
///         )),
///     });
///     let outcome_record = build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
///         namespace: Some(namespace),
///         stage_key: Some(stage_key),
///         input_fingerprint: Some(fp_record.composite_fingerprint()),
///         deduplication_identity: Some(None),
///         envelope: Some(build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
///             fencing_token: Some(FencingToken::initial()),
///             settled_at_unix_millis: Some(1_700_000_000_000),
///             payload: Some(SettlementOutcomePayload::OutputProducts {
///                 slots: vec![build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
///                     slot_index: Some(0),
///                     custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
///                     encoded_bytes: Some(vec![0xAA; 32]),
///                 })],
///             }),
///             ..Default::default()
///         })),
///         output_slot_declarations: Some(vec![slot_decl]),
///     });
///     let settled = adapter.invoke(
///         IdempotencyStorePortParams { plan_params: plan_params.clone() },
///         IdempotencyStorePayload {
///             input_form: IdempotencyStoreInputForm::SettleStageOutcome {
///                 scope_kind: IdempotencyScopeKind::StageExecution,
///                 record_version: SettlementOutcomeRecordVersion::V1,
///                 outcome_form,
///                 observed_fact_kind: None,
///             },
///             input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
///                 fencing_token: FencingToken::initial(),
///                 outcome_record,
///                 single_use_output_custody: vec![out_slot],
///             })),
///         },
///     ).await?;
///     let claimed = adapter.invoke(
///         IdempotencyStorePortParams { plan_params },
///         IdempotencyStorePayload {
///             input_form: IdempotencyStoreInputForm::ClaimSingleUseOutputs {
///                 scope_kind: IdempotencyScopeKind::StageExecution,
///                 claimed_output_slots: vec![SingleUseCustodySlotForm::IssuanceSecret(
///                     IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
///                 )],
///             },
///             input: IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(ClaimSingleUseOutputsRequest {
///                 stage_key,
///                 requested_slots: vec![slot_decl],
///             })),
///         },
///     ).await?;
///     Ok::<_, Box<dyn std::error::Error>>((acquired, settled, claimed))
/// })?;
///
/// // Assert
/// assert_eq!(adapter.declaration(), &declaration);
/// assert_eq!(adapter.holder_principal(), &holder_principal);
/// assert!(debug_text.contains("RedbIdempotencyStoreAdapter") && debug_text.contains("EvmBytes20"));
/// assert!(!debug_text.contains("filesystem_port"));
/// assert!(matches!(
///     acquired,
///     IdempotencyStoreOutput::StageLeaseOrReplay(resp)
///         if matches!(resp.decision, StageLeaseAcquisitionDecision::LeaseGranted(ref g) if g.active_fencing_token == FencingToken::initial())
/// ));
/// assert!(matches!(settled, IdempotencyStoreOutput::StageOutcomeSettled(_)));
/// assert!(matches!(
///     claimed,
///     IdempotencyStoreOutput::SingleUseOutputsClaimed(resp) if resp.claimed_outputs.issuance_secrets.len() == 1
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct RedbIdempotencyStoreAdapter {
    pub(super) declaration: RedbIdempotencyStoreDeclaration,
    pub(super) holder_namespace: IdempotencyNamespace,
    pub(super) holder_principal: PrincipalId,
    pub(super) stores_dir_relative_path: ScopedRelativePath,
    pub(super) store_file_relative_path: ScopedRelativePath,
    pub(super) clock_deps: CallClockDeps,
    pub(super) filesystem_declaration: FilesystemDeclaration,
    pub(super) filesystem_port: OwnedFilesystemPort,
    pub(super) at_rest_cipher_deps: AtRestCipherCallDeps,
    pub(super) coordinator: StoreCoordinator,
}

impl fmt::Debug for RedbIdempotencyStoreAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedbIdempotencyStoreAdapter")
            .field("declaration", &self.declaration)
            .field(
                "holder_principal_form",
                &self.holder_principal.form_descriptor(),
            )
            .finish()
    }
}
