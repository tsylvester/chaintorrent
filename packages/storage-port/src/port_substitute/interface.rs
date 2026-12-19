//! Public closed substitute mode and outer-edge fault identifiers, initial service state, constructor parameters,
//! and substitute member error for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, InputFingerprint, ObservedSettlementFactKind,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::declaration::{
    StorageBudgetDomain, StorageCheckpointForm, StorageDeclaration, StorageDeclarationError,
    StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm,
};
use crate::error::{StorageFailedOperationForm, StoragePreCustodyDisposition};

#[cfg(test)]
pub(super) use super::interface_contract::BoxedSendTestFuture;
pub use super::interface_contract::{
    MAX_PORT_CONTRACT_CASES_PER_FORM, StoragePortContractCheck, StoragePortContractDeps,
    StoragePortContractError, StoragePortContractFn, StoragePortContractFuture,
    StoragePortContractParams, StoragePortContractPayload, StoragePortContractRegressionCase,
    StoragePortContractReturn, StoragePortContractSubject, StoragePortContractSuccessReturn,
};
pub(super) use super::interface_state::{
    BoundReachedEvent, DomainConflictFailure, ExistingIdempotencyDisposition,
    FreshInputAcceptanceProjection, IdempotencyRecord, InternalCpStagingReturn,
    InternalEnvelopeMemberReturn, InternalFencingTokenMemberReturn, InternalPortExecReturn,
    InternalTxStagingReturn, InternalUnitMemberReturn, InternalValidatedFreshReturn,
    MutatingCallContext, OuterEdgeFaultConfig, PreparedMutatingExecution,
    ResumePlanAcceptanceProjection, StagedCheckpointEffect, StagedCommitCandidate,
    StagedInFlightMutation, StagedTransactionOutcome, StorageCheckpointKey, StoreTableMap,
    StoredCheckpointRecord, SubstituteInvokeTelemetry, SubstituteSpanMetadata,
    SubstituteStoreState, SubstituteSyncInvokeResult, SubstituteTimer, ValidatedFreshInvocation,
};

/// Closed test-support identifier classifying all nine initial [`StorageSubstituteServiceState`] operating and fault modes.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING-AND-MODE, BRANCH-CLOSED-SET-ORDER
/// // Contract: StorageSubstituteMode, StorageOuterEdgePreCustodyFault, and StoragePortContractCheck enumerate strictly ascending ALL slices with canonical snake-case spellings, and StorageSubstituteServiceState::mode projects each state arm.
/// // Arrange: StorageSubstituteMode::ALL, StorageOuterEdgePreCustodyFault::ALL, StoragePortContractCheck::ALL, and an OuterEdgePreCustodyFailure service state.
/// // Act: project canonical spellings and mode(), and verify strict ascending Ord across all three ALL arrays.
/// // Assert: spellings match canonical snake-case literals, mode() returns OuterEdgePreCustodyFailure, and every adjacent ALL pair satisfies windows[0] < windows[1].
/// use storage_port::error::StoragePreCustodyDisposition;
/// use storage_port::port_substitute::{
///     StorageOuterEdgePreCustodyFault, StoragePortContractCheck, StorageSubstituteMode,
///     StorageSubstituteServiceState,
/// };
///
/// // Arrange
/// let modes = StorageSubstituteMode::ALL;
/// let faults = StorageOuterEdgePreCustodyFault::ALL;
/// let checks = StoragePortContractCheck::ALL;
/// let state = StorageSubstituteServiceState::OuterEdgePreCustodyFailure {
///     disposition: StoragePreCustodyDisposition::PreEffectFailure,
///     fault: StorageOuterEdgePreCustodyFault::StoreUnavailable,
/// };
///
/// // Act
/// let first_mode_name = modes[0].name();
/// let first_fault_name = faults[0].name();
/// let first_check_name = checks[0].name();
/// let projected_mode = state.mode();
///
/// // Assert
/// assert_eq!(first_mode_name, "operational");
/// assert_eq!(first_fault_name, "store_unavailable");
/// assert_eq!(first_check_name, "snapshot_read_write_and_canonical_ordering");
/// assert_eq!(projected_mode, StorageSubstituteMode::OuterEdgePreCustodyFailure);
/// assert!(modes.windows(2).all(|pair| pair[0] < pair[1]));
/// assert!(faults.windows(2).all(|pair| pair[0] < pair[1]));
/// assert!(checks.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageSubstituteMode {
    /// Normal transactional operation (`"operational"`).
    Operational,
    /// Outer-edge pre-custody backing-store refusal ahead of byte decoding (`"outer_edge_pre_custody_failure"`).
    OuterEdgePreCustodyFailure,
    /// Isolated [`StorageBudgetDomain`] capacity exhaustion (`"budget_domain_quota_exhausted"`).
    BudgetDomainQuotaExhausted,
    /// Simulated pre-commit crash discarding uncommitted working state (`"crash_before_commit"`).
    CrashBeforeCommit,
    /// Simulated post-custody unsettled in-flight crash holding an active lease (`"ambiguous_crash_in_flight"`).
    AmbiguousCrashInFlight,
    /// Simulated post-commit notification drop after durable state and settlement commit (`"settled_failure_after_commit"`).
    SettledFailureAfterCommit,
    /// Pre-seeded active unsettled lease entry (`"seeded_live_lease_key"`).
    SeededLiveLeaseKey,
    /// Pre-seeded settled observed-failure outcome entry (`"seeded_replayed_failure_key"`).
    SeededReplayedFailureKey,
    /// Pre-seeded settled claim-once single-use output entry whose output was already claimed (`"claimed_single_use_output_key"`).
    ClaimedSingleUseOutputKey,
}

/// Closed test-support identifier classifying outer-edge pre-custody storage faults unreachable by request payloads alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageOuterEdgePreCustodyFault {
    /// Backing store is unavailable before transaction open (`"store_unavailable"`).
    StoreUnavailable,
    /// Backing store is mounted read-only or denies pre-custody access (`"read_only_backing_store"`).
    ReadOnlyBackingStore,
    /// Backing store file header failed pre-custody integrity check (`"corrupted_store_header"`).
    CorruptedStoreHeader,
}

/// Closed explicit initial service state configuring [`super::InMemoryStoragePort::new`] valid by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageSubstituteServiceState {
    /// Normal transactional operation starting with empty tables, checkpoints, and idempotency records.
    Operational {
        /// Optional monotonic lease fencing high-water floor initialized at construction.
        initial_fencing_floor: Option<FencingToken>,
    },
    /// Refuses every accepted call ahead of canonical byte decoding with a narrowed pre-custody disposition.
    OuterEdgePreCustodyFailure {
        /// Narrowed pre-custody disposition (`ValueRefusal` or `PreEffectFailure`) admitting single-use move recovery.
        disposition: StoragePreCustodyDisposition,
        /// Closed outer-edge fault surfaced inside [`StorageSubstituteMemberError::OuterEdgePreCustody`].
        fault: StorageOuterEdgePreCustodyFault,
    },
    /// Refuses mutating calls targeting `exhausted_domain` while keeping reads and the remaining two budget domains operational.
    BudgetDomainQuotaExhausted {
        /// Exhausted [`StorageBudgetDomain`] refused on mutating transactions and mutating checkpoints.
        exhausted_domain: StorageBudgetDomain,
        /// Optional monotonic lease fencing high-water floor initialized at construction.
        initial_fencing_floor: Option<FencingToken>,
    },
    /// Simulates abrupt pre-commit crash rollback on the next `remaining_crashes` cleanly staged mutating calls.
    CrashBeforeCommit {
        /// Count of staged mutating calls that discard uncommitted working state before committing.
        remaining_crashes: u32,
        /// Optional monotonic lease fencing high-water floor initialized at construction.
        initial_fencing_floor: Option<FencingToken>,
    },
    /// Simulates unsettled post-custody crash holding an active lease on the next `remaining_crashes` irreversible mutating calls.
    AmbiguousCrashInFlight {
        /// Count of staged irreversible mutating calls that commit single-use custody and stop in-flight.
        remaining_crashes: u32,
        /// Optional monotonic lease fencing high-water floor initialized at construction.
        initial_fencing_floor: Option<FencingToken>,
    },
    /// Simulates post-commit notification loss on the next `remaining_failures` committed mutating calls.
    SettledFailureAfterCommit {
        /// Count of committed mutating calls returning `SettledPostEffectFailure` after durable state commit.
        remaining_failures: u32,
        /// Optional monotonic lease fencing high-water floor initialized at construction.
        initial_fencing_floor: Option<FencingToken>,
    },
    /// Pre-seeds an active unsettled lease entry at construction for single-call `LiveLeaseConflict` or `Fresh` takeover tests.
    SeededLiveLeaseKey {
        /// Pre-seeded unsettled [`StageIdempotencyKey`].
        in_flight_key: StageIdempotencyKey,
        /// Payload fingerprint bound to `in_flight_key`.
        input_fingerprint: InputFingerprint,
        /// Mutating operation form bound to `in_flight_key`.
        operation_form: StorageFailedOperationForm,
        /// Active lease fencing token guarding `in_flight_key`.
        active_lease_token: FencingToken,
    },
    /// Pre-seeds a settled data-only observed-failure record at construction for single-call `ReplayedFailure` tests.
    SeededReplayedFailureKey {
        /// Pre-seeded settled [`StageIdempotencyKey`] whose `issued_at_unix_millis` timestamps the observation.
        settled_key: StageIdempotencyKey,
        /// Payload fingerprint bound to `settled_key`.
        input_fingerprint: InputFingerprint,
        /// Mutating operation form bound to `settled_key`.
        operation_form: StorageFailedOperationForm,
        /// Additive settlement record version for the replayed `SettlementOutcomeEnvelope`.
        record_version: SettlementOutcomeRecordVersion,
        /// Authoritative fencing token recorded on the settled observation.
        authoritative_fencing_token: FencingToken,
        /// Objective external-service settlement fact classification.
        observed_fact_kind: ObservedSettlementFactKind,
    },
    /// Pre-seeds a settled claim-once single-use output record whose output was already claimed and erased.
    ClaimedSingleUseOutputKey {
        /// Pre-seeded settled [`StageIdempotencyKey`] reaching `AlreadyClaimedSingleUseOutput`.
        claimed_key: StageIdempotencyKey,
        /// Payload fingerprint bound to `claimed_key`.
        input_fingerprint: InputFingerprint,
        /// Mutating operation form bound to `claimed_key`.
        operation_form: StorageFailedOperationForm,
        /// Optional monotonic lease fencing high-water floor initialized from the claimed settlement.
        authoritative_fencing_token: Option<FencingToken>,
    },
}

/// Typed constructor parameters passed to [`super::InMemoryStoragePort::new`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-SUBSTITUTE-NEW-INITIAL-STATE, BRANCH-INVOKE-ATOMIC-TRANSACTION-COMMIT-AND-POST-COMMIT-OUTCOME, BRANCH-INVOKE-READ-SNAPSHOT-ISOLATED-SUCCESS, BRANCH-SUBSTITUTE-DIAGNOSTICS-AND-LOCAL-ERROR-SOURCE
/// // Contract: InMemoryStoragePort::new initializes empty deterministic stores, commits an AtomicWrite transaction, serves an isolated ReadSnapshot in canonical key order, and formats secret-free Debug metadata.
/// // Arrange: operational InMemoryStoragePort built via build_in_memory_storage_port, an AtomicWrite Jobs UpsertRecord payload carrying marker bytes, and a ReadSnapshot GetByKey payload.
/// // Act: poll IStoragePort::invoke for AtomicWrite, poll IStoragePort::invoke for ReadSnapshot, and format InMemoryStoragePort with Debug.
/// // Assert: AtomicWrite resolves to CommittedWrite(applied_operation_count = 1), ReadSnapshot returns the stored record, and Debug text carries mode "operational" while omitting raw record marker bytes.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
///     build_input_fingerprint, build_stage_idempotency_key,
/// };
/// use storage_port::declaration::{
///     DecodeStorageTransactionResponseParams, MAX_TRANSACTION_OPERATIONS_U16,
///     STORAGE_BYTES64_WIDTH, StoragePlanParamsConstructorParamsOverrides, StorageSchemaVersion,
///     StorageStageOperationPlan, StorageTableKeyView, StorageTableOperationView,
///     StorageTableRecordView, StorageTableSchemaForm, StorageTransactionFencingView,
///     StorageTransactionForm, StorageTransactionMode,
///     StorageTransactionRequestConstructorParamsOverrides,
///     StorageTransactionRequestViewOverrides, StorageTransactionResponseView,
///     StorageTransactionResultForm, TransactionalMetadataRecordViewOverrides,
///     build_storage_plan_params, build_storage_transaction_request_product,
///     build_storage_transaction_request_view, build_transactional_metadata_record_view,
/// };
/// use storage_port::port::{
///     IStoragePort, StorageInput, StorageInputOverrides, StorageInvocationEnvelopeOverrides,
///     StorageOutput, StoragePayloadOverrides, StoragePortParamsOverrides,
///     StorageTransactionInvocationInputsConstructorParamsOverrides, build_storage_input,
///     build_storage_invocation_envelope, build_storage_payload, build_storage_port_params,
///     build_storage_transaction_invocation_inputs,
/// };
/// use storage_port::port_substitute::{
///     InMemoryStoragePortConstructorParamsOverrides, build_in_memory_storage_port,
/// };
///
/// // Arrange
/// let port = build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides::default());
/// let jobs_schema = StorageTableSchemaForm::Jobs {
///     schema_version: StorageSchemaVersion::V1,
/// };
/// let write_form = StorageTransactionForm::AtomicWrite {
///     table_schema: jobs_schema,
/// };
/// let read_form = StorageTransactionForm::ReadSnapshot {
///     table_schema: jobs_schema,
/// };
/// let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
/// let fingerprint = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
/// let key = StorageTableKeyView::Bytes64Key([0x42_u8; STORAGE_BYTES64_WIDTH]);
/// let record = StorageTableRecordView::TransactionalMetadata(Box::new(
///     build_transactional_metadata_record_view(TransactionalMetadataRecordViewOverrides {
///         canonical_data_bytes: Some(b"SECRET_ROW_MARKER_BYTES".to_vec()),
///         ..TransactionalMetadataRecordViewOverrides::default()
///     }),
/// ));
/// let write_req = build_storage_transaction_request_product(
///     StorageTransactionRequestConstructorParamsOverrides {
///         form: Some(write_form),
///         view: Some(build_storage_transaction_request_view(
///             StorageTransactionRequestViewOverrides {
///                 fencing: Some(StorageTransactionFencingView::StageIdempotent {
///                     idempotency_key: stage_key,
///                     input_fingerprint: fingerprint,
///                 }),
///                 operations: Some(vec![StorageTableOperationView::UpsertRecord {
///                     key: key.clone(),
///                     record: record.clone(),
///                 }]),
///             },
///         )),
///     },
/// );
/// let write_payload = build_storage_payload(StoragePayloadOverrides {
///     idempotency_key: Some(stage_key),
///     fencing_token: Some(None),
///     input_fingerprint: Some(Some(fingerprint)),
///     envelope: Some(build_storage_invocation_envelope(
///         StorageInvocationEnvelopeOverrides {
///             envelope: Some(storage_port::port::StorageInvocationEnvelope::Fresh(
///                 build_storage_input(StorageInputOverrides {
///                     input: Some(StorageInput::Transaction(
///                         build_storage_transaction_invocation_inputs(
///                             StorageTransactionInvocationInputsConstructorParamsOverrides {
///                                 request: Some(write_req),
///                                 attached_single_use_inputs: None,
///                             },
///                         ),
///                     )),
///                 }),
///             )),
///         },
///     )),
/// });
/// let write_params = build_storage_port_params(StoragePortParamsOverrides::default());
/// let read_req = build_storage_transaction_request_product(
///     StorageTransactionRequestConstructorParamsOverrides {
///         form: Some(read_form),
///         view: Some(build_storage_transaction_request_view(
///             StorageTransactionRequestViewOverrides {
///                 fencing: Some(StorageTransactionFencingView::ReadOnly),
///                 operations: Some(vec![StorageTableOperationView::GetByKey {
///                     key: key.clone(),
///                 }]),
///             },
///         )),
///     },
/// );
/// let read_params = build_storage_port_params(StoragePortParamsOverrides {
///     plan_params: Some(build_storage_plan_params(
///         StoragePlanParamsConstructorParamsOverrides {
///             operation_plan: Some(StorageStageOperationPlan::Transaction {
///                 expected_table_schema: jobs_schema,
///                 required_mode: StorageTransactionMode::ReadOnlySnapshot,
///                 requires_fencing_token: false,
///                 max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
///             }),
///         },
///     )),
/// });
/// let read_payload = build_storage_payload(StoragePayloadOverrides {
///     idempotency_key: Some(stage_key),
///     fencing_token: Some(None),
///     input_fingerprint: Some(None),
///     envelope: Some(storage_port::port::StorageInvocationEnvelope::Fresh(
///         StorageInput::Transaction(build_storage_transaction_invocation_inputs(
///             StorageTransactionInvocationInputsConstructorParamsOverrides {
///                 request: Some(read_req),
///                 attached_single_use_inputs: None,
///             },
///         )),
///     )),
/// });
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut write_fut = port.invoke(write_params, write_payload);
/// let Poll::Ready(Ok(StorageOutput::Transaction(write_resp))) = write_fut.as_mut().poll(&mut cx) else {
///     return Err("expected ready CommittedWrite transaction output".into());
/// };
/// let mut read_fut = port.invoke(read_params, read_payload);
/// let Poll::Ready(Ok(StorageOutput::Transaction(read_resp))) = read_fut.as_mut().poll(&mut cx) else {
///     return Err("expected ready SnapshotRecords transaction output".into());
/// };
/// let debug_text = format!("{port:?}");
///
/// // Assert
/// let write_decoded = write_resp.decode_receipt(DecodeStorageTransactionResponseParams {
///     accepted_form: StorageTransactionResultForm::CommittedWriteReceipt {
///         table_schema: jobs_schema,
///         fenced: false,
///     },
///     expected_request_form: Some(write_form),
/// })?;
/// assert!(matches!(
///     write_decoded.view,
///     StorageTransactionResponseView::CommittedWrite {
///         applied_operation_count: 1,
///         authoritative_fencing_token: None,
///         retained_holding_kind: None,
///         ..
///     }
/// ));
/// let read_decoded = read_resp.decode_receipt(DecodeStorageTransactionResponseParams {
///     accepted_form: StorageTransactionResultForm::SnapshotRecords {
///         table_schema: jobs_schema,
///     },
///     expected_request_form: Some(read_form),
/// })?;
/// let StorageTransactionResponseView::SnapshotRecords { records } = read_decoded.view else {
///     return Err("expected SnapshotRecords view".into());
/// };
/// assert_eq!(records.len(), 1);
/// assert_eq!(records[0].key, key);
/// assert_eq!(records[0].record, record);
/// assert!(debug_text.contains("operational"));
/// assert!(!debug_text.contains("SECRET_ROW_MARKER_BYTES"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InMemoryStoragePortConstructorParams {
    /// Pre-fold static capability and holder-scoped store-root declaration enforced by [`super::InMemoryStoragePort`].
    pub declaration: StorageDeclaration,
    /// Explicit closed initial operational, fault-injection, or pre-seeded idempotency state.
    pub initial_state: StorageSubstituteServiceState,
}

/// Uniquely owned thread-safe member error (`Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes)
/// surfaced inside [`crate::error::StorageErrorCause::MemberSource`] by [`super::InMemoryStoragePort`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageSubstituteMemberError {
    /// Receipt decode or boundary product failure originating in [`crate::declaration`].
    Declaration(StorageDeclarationError),
    /// Single-use wrapper inspection or commit failure originating in [`boundary_wrappers::single_use_wrapper`].
    SingleUseWrapper(SingleUseWrapperError),
    /// Deployment-identity single-use receipt or commit failure originating in [`protocol_products::deployment_identity`].
    DeploymentIdentity(DeploymentIdentityError),
    /// Fencing-token advance or settlement-envelope validation failure originating in [`boundary_wrappers::idempotency_primitives`].
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Simulated outer-edge pre-custody backing-store fault triggered ahead of byte decoding.
    OuterEdgePreCustody {
        /// Closed outer-edge fault identifier.
        fault: StorageOuterEdgePreCustodyFault,
    },
    /// Mutating transaction or mutating checkpoint refused because `budget_domain`'s quota is exhausted (`SW-05`).
    BudgetQuotaExhausted {
        /// Exhausted [`StorageBudgetDomain`].
        budget_domain: StorageBudgetDomain,
    },
    /// Outer [`crate::port::StoragePayload`] `(idempotency_key, fencing_token, input_fingerprint)` disagreed with decoded inner request metadata.
    PayloadMetadataDisagreesWithRequest {
        /// Decoded failed operation form whose header metadata disagreed with [`crate::port::StoragePayload`].
        operation_form: StorageFailedOperationForm,
    },
    /// Decoded transaction operation batch exceeded the stage-plan or member `max_batch_operations` ceiling.
    BatchOperationsExceedPlanLimit {
        /// Actual decoded operation count.
        actual_count: usize,
        /// Effective admitted batch operation ceiling.
        max_batch_operations: u16,
    },
    /// Non-mutating `ReadSnapshot` carried non-empty `attached_single_use_inputs`.
    UnexpectedSingleUseOnReadSnapshot {
        /// Count of unexpected single-use inputs attached to `ReadSnapshot` and recovered by move.
        attached_count: usize,
    },
    /// Transaction carried a `SecretWrapper`-backed single-use attachment prohibited under `ZeroRawSecretAndZeroErrorPersistence`.
    SecretBearingSingleUseAttachment {
        /// Closed secret form descriptor of the refused attachment.
        secret_form: SecretFormDescriptor,
        /// Closed secret custody classification of the refused attachment.
        custody_class: SecretCustodyClass,
    },
    /// Checkpoint `table_schemas` named a table schema outside the member's accepted schemas or checkpoint store root.
    UnacceptedCheckpointTableSchema {
        /// Checkpoint form whose `table_schemas` list carried `table_schema`.
        checkpoint_form: StorageCheckpointForm,
        /// Out-of-scope [`StorageTableSchemaForm`] refused ahead of state mutation.
        table_schema: StorageTableSchemaForm,
    },
    /// Mutating call presented a `FencingToken` less than or equal to the store's `authoritative_floor`.
    SupersededFencingToken {
        /// Stale or equal fencing token presented by the caller.
        presented: FencingToken,
        /// Current monotonic high-water fencing floor held by the store.
        authoritative_floor: FencingToken,
    },
    /// `ResumeByKey` referenced a [`StageIdempotencyKey`] with zero custodied in-flight mutation.
    UnknownResumeIdempotencyKey {
        /// Plan-derived mutating operation form of the refused `ResumeByKey` call.
        operation_form: StorageFailedOperationForm,
    },
    /// Mid-batch `CompareAndSwapRecord` precondition disagreed with the isolated working table state.
    CompareAndSwapConflict {
        /// Table schema whose atomic batch rolled back on compare-and-swap conflict.
        table_schema: StorageTableSchemaForm,
    },
    /// `CreateCheckpoint` or `PrepareMigration` reused an already-occupied `(store_root, checkpoint_id_bytes64)`.
    DuplicateCheckpointIdentifier {
        /// Target store root whose checkpoint identifier was already occupied.
        store_root: StorageRootIdentifier,
    },
    /// `VerifyCheckpoint` or `RollbackCheckpoint` referenced a missing `(store_root, checkpoint_id_bytes64)` snapshot.
    CheckpointNotFound {
        /// Target store root where the requested checkpoint snapshot was absent.
        store_root: StorageRootIdentifier,
    },
    /// `VerifyCheckpoint` or `RollbackCheckpoint` schema version disagreed with the stored checkpoint snapshot version.
    CheckpointVersionMismatch {
        /// Target store root of the mismatched checkpoint snapshot.
        store_root: StorageRootIdentifier,
        /// Schema version expected by the verify or rollback request.
        expected_version: StorageSchemaVersion,
        /// Schema version recorded on the stored checkpoint snapshot.
        actual_version: StorageSchemaVersion,
    },
    /// `CommitMigration` lacked a matching uncommitted `PrepareMigration` entry or replayed its `presence_nonce`.
    MigrationTargetOrNonceConflict {
        /// Refused `CommitMigration` checkpoint form.
        checkpoint_form: StorageCheckpointForm,
    },
    /// Simulated pre-commit crash discarded the staged working snapshot before the commit barrier.
    SimulatedCrashBeforeCommit {
        /// Staged mutating operation form aborted before commit.
        operation_form: StorageFailedOperationForm,
    },
    /// Simulated post-custody unsettled crash left the staged mutation and active lease in flight.
    SimulatedAmbiguousInFlightCrash {
        /// Irreversible mutating operation form held in flight under its active lease.
        operation_form: StorageFailedOperationForm,
    },
    /// Simulated post-commit notification loss after state and `SettlementOutcomeEnvelope` committed durably.
    SimulatedPostCommitNotificationDrop {
        /// Committed mutating operation form whose first response notification was dropped.
        operation_form: StorageFailedOperationForm,
    },
}
