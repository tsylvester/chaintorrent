//! Public width, ceiling, and digest constants, closed storage identifiers, return type aliases, and secret-free
//! [`StorageDeclarationError`] surface for [`super`].

pub use super::interface_checkpoint_products::StorageDeclarationError;

/// Single leading `u8` encoding-version wire discriminant byte prepended ahead of every product frame (`1`).
pub const STORAGE_ENCODING_VERSION_TAG_BYTES: usize = 1;

/// Canonical `512`-bit (`64`-byte) width for table keys, integrity digests, target commitments, and custody-slot digests.
pub const STORAGE_BYTES64_WIDTH: usize = 64;

/// Canonical `256`-bit (`32`-byte) presence-confirmation nonce width inside [`super::SingleUseStorageCheckpointTicket`].
pub const STORAGE_PRESENCE_NONCE_BYTES: usize = 32;

/// Exact fixed encoded byte width (`1 + 4 + 32 + 64 + 8 = 109`) of a `V1`-prefixed [`super::SingleUseStorageCheckpointTicket`].
pub const SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES: usize = 109;

/// Minimum admitted Unix timestamp in milliseconds (`1`, refusing zero uninitialized timestamps).
pub const MIN_STORAGE_UNIX_MILLIS: u64 = 1;

/// Maximum per-object byte length (`17_179_869_184`, `16 GiB`) for indexed CAS tarballs and swarm ciphertexts.
pub const MAX_STORED_OBJECT_BYTES: u64 = 17_179_869_184;

/// Maximum canonical byte length (`4_096`, `4 KiB`) of a transactional metadata, settings, consent-trace, or state-view row payload.
pub const MAX_TABLE_RECORD_VALUE_BYTES: usize = 4_096;

/// Maximum multi-homed [`protocol_products::swarm_locators::SwarmLocatorProduct`] attachments per `ciphertext_index` entry (`8`).
pub const MAX_LOCATORS_PER_CIPHERTEXT: usize = 8;

/// Maximum per-live-parameter-set sidecar bindings recorded on one `ciphertext_index` entry (`16`).
pub const MAX_HELD_SIDECARS_PER_CIPHERTEXT: usize = 16;

/// Maximum atomic operations in a single [`super::StorageTransactionRequestProduct`] batch (`16`).
pub const MAX_TRANSACTION_OPERATIONS: usize = 16;

/// Maximum atomic operations in a single transaction expressed as `u16` (`16`).
pub const MAX_TRANSACTION_OPERATIONS_U16: u16 = 16;

/// Maximum keyed records returned in a single [`super::StorageTransactionResponseProduct`] snapshot (`16`).
pub const MAX_SNAPSHOT_RETURNED_RECORDS: usize = 16;

/// Maximum distinct [`super::StorageTableSchemaForm`] descriptors enumerated in one checkpoint request (`17`).
pub const MAX_CHECKPOINT_TABLE_SCHEMAS: usize = 17;

/// Maximum versioned outer encoded byte ceiling (`49_152`, `48 KiB`) for [`super::StorageTransactionRequestProduct`].
pub const MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES: usize = 49_152;

/// Maximum versioned outer encoded byte ceiling (`49_152`, `48 KiB`) for [`super::StorageTransactionResponseProduct`].
pub const MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES: usize = 49_152;

/// Maximum versioned outer encoded byte ceiling (`4_096`, `4 KiB`) for [`super::StorageCheckpointRequestProduct`].
pub const MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES: usize = 4_096;

/// Maximum versioned outer encoded byte ceiling (`4_096`, `4 KiB`) for [`super::StorageCheckpointResponseProduct`].
pub const MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES: usize = 4_096;

/// Header byte width `[product_kind.wire_code(), form_wire_code]` in `KMAC256` keyed-digest transcripts (`2`).
pub const STORAGE_PRODUCT_DIGEST_HEADER_BYTES: usize = 2;

/// Little-endian `u32` length-prefix byte width in `KMAC256` keyed-digest transcripts (`4`).
pub const STORAGE_PRODUCT_DIGEST_LENGTH_PREFIX_BYTES: usize = 4;

/// Maximum caller `context` byte length (`16_370`) accepted by `<Product>::keyed_digest` so worst-case `65_532`-byte transcripts fit inside `SecretWrapper`.
pub const MAX_STORAGE_DIGEST_CONTEXT_BYTES: usize = 16_370;

/// Non-empty `35`-byte `NIST SP 800-185` `KMAC256` customization string isolating `storage-port` product fingerprints.
pub const STORAGE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.storage-port.digest.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CheckedStorageTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type InternalTranscriptDimensionsReturn =
    Result<CheckedStorageTranscriptDimensions, StorageDeclarationError>;
pub(super) type InternalAdmissionReturn<T> = Result<T, StorageDeclarationError>;
pub(super) type InternalOptionalAdmissionReturn<T> = Result<Option<T>, StorageDeclarationError>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalCorruptFrameBytesStrategy = proptest::prelude::BoxedStrategy<Vec<u8>>;
pub(super) type InternalUnitReturn = Result<(), StorageDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, StorageDeclarationError>;
pub(super) type InternalU8Return = Result<u8, StorageDeclarationError>;
pub(super) type InternalU16Return = Result<u16, StorageDeclarationError>;
pub(super) type InternalU32Return = Result<u32, StorageDeclarationError>;
pub(super) type InternalU64Return = Result<u64, StorageDeclarationError>;
pub(super) type InternalBoolReturn = Result<bool, StorageDeclarationError>;

/// Closed identifier naming every closed identifier and form-descriptor domain in [`super`] for typed refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageDeclarationDomain {
    /// [`StorageDeclarationDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// [`StorageIdentifier`] domain (`"storage_member"`, wire code `2`).
    StorageMember,
    /// [`StorageEncodingVersion`] domain (`"encoding_version"`, wire code `3`).
    EncodingVersion,
    /// [`StorageSchemaVersion`] domain (`"schema_version"`, wire code `4`).
    SchemaVersion,
    /// [`StorageRootIdentifier`] domain (`"store_root"`, wire code `5`).
    StoreRoot,
    /// [`StorageBudgetDomain`] domain (`"budget_domain"`, wire code `6`).
    BudgetDomain,
    /// [`StorageTableId`] domain (`"table_id"`, wire code `7`).
    TableId,
    /// [`StorageHoldingKind`] domain (`"holding_kind"`, wire code `8`).
    HoldingKind,
    /// [`StorageTransactionMode`] domain (`"transaction_mode"`, wire code `9`).
    TransactionMode,
    /// [`StorageIsolationLevel`] domain (`"isolation_level"`, wire code `10`).
    IsolationLevel,
    /// [`StorageRecordOperationKind`] domain (`"record_operation_kind"`, wire code `11`).
    RecordOperationKind,
    /// [`StorageCheckpointOperationKind`] domain (`"checkpoint_operation_kind"`, wire code `12`).
    CheckpointOperationKind,
    /// [`StorageInputSlot`] domain (`"input_slot"`, wire code `13`).
    InputSlot,
    /// [`StorageInheritedProperty`] domain (`"inherited_property"`, wire code `14`).
    InheritedProperty,
    /// [`StorageFinalityMode`] domain (`"finality_mode"`, wire code `15`).
    FinalityMode,
    /// [`StorageCrashRepetitionBehavior`] domain (`"crash_repetition"`, wire code `16`).
    CrashRepetition,
    /// [`StorageInnerBackingKind`] domain (`"inner_backing_kind"`, wire code `17`).
    InnerBackingKind,
    /// [`StorageCrossSlotRelation`] domain (`"cross_slot_relation"`, wire code `18`).
    CrossSlotRelation,
    /// [`StorageProductKind`] domain (`"product_kind"`, wire code `19`).
    ProductKind,
    /// [`super::StorageTableSchemaForm`] domain (`"table_schema_form"`, wire code `20`).
    TableSchemaForm,
    /// [`super::StorageTransactionForm`] domain (`"transaction_form"`, wire code `21`).
    TransactionForm,
    /// [`super::StorageTransactionResultForm`] domain (`"transaction_result_form"`, wire code `22`).
    TransactionResultForm,
    /// [`super::StorageCheckpointForm`] domain (`"checkpoint_form"`, wire code `23`).
    CheckpointForm,
    /// [`super::StorageCheckpointResultForm`] domain (`"checkpoint_result_form"`, wire code `24`).
    CheckpointResultForm,
}

/// Two-arm boundary admission return type for [`StorageDeclarationDomain`].
pub type StorageDeclarationDomainAdmissionReturn =
    Result<StorageDeclarationDomain, StorageDeclarationError>;

/// Closed production member identifier naming selectable `storage-port` adapter packages (`"redb"`, wire code `1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageIdentifier {
    /// Embedded `redb` crash-consistent B-tree transactional storage adapter (`"redb"`, wire code `1`).
    Redb,
}

/// Two-arm boundary admission return type for [`StorageIdentifier`].
pub type StorageIdentifierAdmissionReturn = Result<StorageIdentifier, StorageDeclarationError>;

/// Closed additive leading-byte encoding version for private canonical boundary product frames (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageEncodingVersion {
    /// Version-1 deterministic big-endian product framing (`"v1"`, wire code `1`).
    V1,
}

/// Two-arm boundary admission return type for [`StorageEncodingVersion`].
pub type StorageEncodingVersionAdmissionReturn =
    Result<StorageEncodingVersion, StorageDeclarationError>;

/// Closed additive persisted table-schema version preserved across upgrades (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageSchemaVersion {
    /// Initial persisted table-schema version (`"v1"`, wire code `1`).
    V1,
}

/// Two-arm boundary admission return type for [`StorageSchemaVersion`].
pub type StorageSchemaVersionAdmissionReturn =
    Result<StorageSchemaVersion, StorageDeclarationError>;

/// Closed identifier naming all six repointable `ST-02` store roots (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageRootIdentifier {
    /// Configuration, entitlements, settings, and consent-trace root (`"configuration"`, wire code `1`).
    Configuration,
    /// Content-addressed plaintext CAS tarball root (`"plaintext_cas"`, wire code `2`).
    PlaintextCas,
    /// Owned and voluntarily seeded swarm ciphertext root (`"owned_ciphertext"`, wire code `3`).
    OwnedCiphertext,
    /// Transactional job, resolution, request, independence, and state-view root (`"job_store"`, wire code `4`).
    JobStore,
    /// Local telemetry and health metadata root (`"logs_and_metrics"`, wire code `5`).
    LogsAndMetrics,
    /// Ephemeral staging and scratch checkpoint root (`"temporary"`, wire code `6`).
    Temporary,
}

/// Two-arm boundary admission return type for [`StorageRootIdentifier`].
pub type StorageRootIdentifierAdmissionReturn =
    Result<StorageRootIdentifier, StorageDeclarationError>;

/// Closed storage capacity budget domain separating ciphertext storage from plaintext CAS and metadata (`SW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageBudgetDomain {
    /// Transactional B-tree metadata capacity budget (`"transactional_metadata"`, wire code `1`).
    TransactionalMetadata,
    /// Plaintext CAS tarball capacity budget (`"plaintext_cas"`, wire code `2`).
    PlaintextCas,
    /// Swarm ciphertext and sidecar capacity budget (`"ciphertext_store"`, wire code `3`).
    CiphertextStore,
}

/// Two-arm boundary admission return type for [`StorageBudgetDomain`].
pub type StorageBudgetDomainAdmissionReturn = Result<StorageBudgetDomain, StorageDeclarationError>;

/// Closed `SW-05` ciphertext holding retention reason distinguishing non-evictable obligations from voluntary seeding.
///
/// # Examples
///
/// ```
/// // Covers: SW-05@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-HOLDING-KIND-OBLIGATED-NON-EVICTABLE, BRANCH-HOLDING-KIND-VOLUNTARY-EVICTABLE, BRANCH-HOLDING-KIND-MERGE-RETENTION-OBLIGATED, BRANCH-HOLDING-KIND-MERGE-RETENTION-VOLUNTARY
/// // Contract: StorageHoldingKind round-trips canonical spellings and nonzero wire codes, marks Obligated non-evictable and Voluntary evictable, and preserves Obligated under merge_retention.
/// // Arrange: StorageHoldingKind::Obligated and StorageHoldingKind::Voluntary.
/// // Act: inspect name, wire_code, boundary admissions, is_evictable, and merge_retention combinations.
/// // Assert: spellings are ("obligated", "voluntary"), wire codes are (1, 2), boundary name and wire-code admissions round-trip, Obligated is non-evictable, Voluntary is evictable, and merge_retention preserves Obligated when mixed and Voluntary when both inputs are Voluntary.
/// use storage_port::declaration::{StorageDeclarationError, StorageHoldingKind};
///
/// // Arrange
/// let obligated = StorageHoldingKind::Obligated;
/// let voluntary = StorageHoldingKind::Voluntary;
///
/// // Act
/// let admitted_by_name = StorageHoldingKind::try_from_name(obligated.name())?;
/// let admitted_by_code = StorageHoldingKind::try_from_wire_code(voluntary.wire_code())?;
/// let merged_mixed = voluntary.merge_retention(obligated);
/// let merged_voluntary = voluntary.merge_retention(voluntary);
///
/// // Assert
/// assert_eq!(obligated.name(), "obligated");
/// assert_eq!(voluntary.name(), "voluntary");
/// assert_eq!(obligated.wire_code(), 1_u8);
/// assert_eq!(voluntary.wire_code(), 2_u8);
/// assert_eq!(admitted_by_name, StorageHoldingKind::Obligated);
/// assert_eq!(admitted_by_code, StorageHoldingKind::Voluntary);
/// assert!(!obligated.is_evictable());
/// assert!(voluntary.is_evictable());
/// assert_eq!(merged_mixed, StorageHoldingKind::Obligated);
/// assert_eq!(merged_voluntary, StorageHoldingKind::Voluntary);
/// # Ok::<(), StorageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageHoldingKind {
    /// Non-evictable obligated holding (`"obligated"`, wire code `1`).
    Obligated,
    /// Quota-evictable voluntary seeding holding (`"voluntary"`, wire code `2`).
    Voluntary,
}

/// Two-arm boundary admission return type for [`StorageHoldingKind`].
pub type StorageHoldingKindAdmissionReturn = Result<StorageHoldingKind, StorageDeclarationError>;

/// Closed identifier naming all eleven transactional storage tables (`1_u8..=11_u8`).
///
/// # Examples
///
/// ```
/// // Covers: SW-05@v2, XA-03@v2, BRANCH-TABLE-AND-OPERATION-CLASSIFICATION-PROJECTIONS
/// // Contract: StorageTableId isolates CiphertextIndex, CasIndex, and metadata tables into separate budget domains and owning store roots.
/// // Arrange: StorageTableId::CiphertextIndex, StorageTableId::CasIndex, and StorageTableId::Jobs.
/// // Act: project budget_domain and store_root on each table identifier.
/// // Assert: CiphertextIndex maps to (CiphertextStore, OwnedCiphertext), CasIndex maps to (PlaintextCas, PlaintextCas), and Jobs maps to (TransactionalMetadata, JobStore).
/// use storage_port::declaration::{
///     StorageBudgetDomain, StorageRootIdentifier, StorageTableId,
/// };
///
/// // Arrange
/// let ct_table = StorageTableId::CiphertextIndex;
/// let cas_table = StorageTableId::CasIndex;
/// let jobs_table = StorageTableId::Jobs;
///
/// // Act
/// let ct_pair = (ct_table.budget_domain(), ct_table.store_root());
/// let cas_pair = (cas_table.budget_domain(), cas_table.store_root());
/// let jobs_pair = (jobs_table.budget_domain(), jobs_table.store_root());
///
/// // Assert
/// assert_eq!(
///     ct_pair,
///     (StorageBudgetDomain::CiphertextStore, StorageRootIdentifier::OwnedCiphertext)
/// );
/// assert_eq!(
///     cas_pair,
///     (StorageBudgetDomain::PlaintextCas, StorageRootIdentifier::PlaintextCas)
/// );
/// assert_eq!(
///     jobs_pair,
///     (StorageBudgetDomain::TransactionalMetadata, StorageRootIdentifier::JobStore)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageTableId {
    /// Saga and background job state table (`"jobs"`, wire code `1`).
    Jobs,
    /// Dependency resolution state table (`"resolutions"`, wire code `2`).
    Resolutions,
    /// Multi-homed swarm ciphertext index table (`"ciphertext_index"`, wire code `3`).
    CiphertextIndex,
    /// Content-addressed plaintext CAS index table (`"cas_index"`, wire code `4`).
    CasIndex,
    /// Entitlement metadata and opaque custody-slot reference table (`"entitlements"`, wire code `5`).
    Entitlements,
    /// Protocol request state table (`"requests"`, wire code `6`).
    Requests,
    /// Relay/provider independence verification table (`"independence"`, wire code `7`).
    Independence,
    /// Settlement-tier-bound `< 4 KiB` `CT-JMT-512` state-view table (`"state_views"`, wire code `8`).
    StateViews,
    /// Principal-scoped settings table (`"settings"`, wire code `9`).
    Settings,
    /// Local subsystem health table (`"health"`, wire code `10`).
    Health,
    /// Principal-scoped consent-trace table (`"consent_trace"`, wire code `11`).
    ConsentTrace,
}

/// Two-arm boundary admission return type for [`StorageTableId`].
pub type StorageTableIdAdmissionReturn = Result<StorageTableId, StorageDeclarationError>;

/// Closed transaction execution mode (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageTransactionMode {
    /// Non-mutating consistent read snapshot (`"read_only_snapshot"`, wire code `1`).
    ReadOnlySnapshot,
    /// Crash-consistent atomic read-write transaction (`"read_write_atomic"`, wire code `2`).
    ReadWriteAtomic,
}

/// Two-arm boundary admission return type for [`StorageTransactionMode`].
pub type StorageTransactionModeAdmissionReturn =
    Result<StorageTransactionMode, StorageDeclarationError>;

/// Closed transactional isolation level (`"snapshot_serializable"`, wire code `1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageIsolationLevel {
    /// Snapshot-isolated serializable transaction semantics (`"snapshot_serializable"`, wire code `1`).
    SnapshotSerializable,
}

/// Two-arm boundary admission return type for [`StorageIsolationLevel`].
pub type StorageIsolationLevelAdmissionReturn =
    Result<StorageIsolationLevel, StorageDeclarationError>;

/// Closed per-record table operation classification (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageRecordOperationKind {
    /// Point lookup by canonical table key (`"get_by_key"`, wire code `1`).
    GetByKey,
    /// Bounded inclusive lexicographic range scan (`"range_scan"`, wire code `2`).
    RangeScan,
    /// Unconditional insert-or-replace record write (`"upsert_record"`, wire code `3`).
    UpsertRecord,
    /// Conditional compare-and-swap record write (`"compare_and_swap_record"`, wire code `4`).
    CompareAndSwapRecord,
    /// Point deletion by canonical table key (`"delete_by_key"`, wire code `5`).
    DeleteByKey,
}

/// Two-arm boundary admission return type for [`StorageRecordOperationKind`].
pub type StorageRecordOperationKindAdmissionReturn =
    Result<StorageRecordOperationKind, StorageDeclarationError>;

/// Closed store-root checkpoint and additive schema-migration operation classification (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageCheckpointOperationKind {
    /// Creates a consistent point-in-time checkpoint (`"create_consistent_checkpoint"`, wire code `1`).
    CreateConsistentCheckpoint,
    /// Verifies integrity of an existing checkpoint without mutating state (`"verify_checkpoint_integrity"`, wire code `2`).
    VerifyCheckpointIntegrity,
    /// Prepares an additive schema migration gated by a single-use ticket (`"prepare_schema_migration"`, wire code `3`).
    PrepareSchemaMigration,
    /// Commits a prepared additive schema migration gated by a single-use ticket (`"commit_schema_migration"`, wire code `4`).
    CommitSchemaMigration,
    /// Rolls a store root back to a verified checkpoint (`"rollback_to_checkpoint"`, wire code `5`).
    RollbackToCheckpoint,
}

/// Two-arm boundary admission return type for [`StorageCheckpointOperationKind`].
pub type StorageCheckpointOperationKindAdmissionReturn =
    Result<StorageCheckpointOperationKind, StorageDeclarationError>;

/// Closed input-slot identifier for `storage-port` form acceptance and receipt refusals (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageInputSlot {
    /// Table-schema input slot (`"table_schema_slot"`, wire code `1`).
    TableSchemaSlot,
    /// Transaction-request product slot (`"transaction_request_slot"`, wire code `2`).
    TransactionRequestSlot,
    /// Checkpoint-request product slot (`"checkpoint_request_slot"`, wire code `3`).
    CheckpointRequestSlot,
    /// Single-use migration-ticket slot (`"migration_ticket_slot"`, wire code `4`).
    MigrationTicketSlot,
}

/// Two-arm boundary admission return type for [`StorageInputSlot`].
pub type StorageInputSlotAdmissionReturn = Result<StorageInputSlot, StorageDeclarationError>;

/// Closed output-form property identifier inherited from an input slot (`1_u8..=7_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageInheritedProperty {
    /// Inherited `StorageTableSchemaForm` (`"table_schema"`, wire code `1`).
    TableSchema,
    /// Inherited `StorageTransactionMode` (`"transaction_mode"`, wire code `2`).
    TransactionMode,
    /// Inherited lease-fencing requirement (`"fencing_requirement"`, wire code `3`).
    FencingRequirement,
    /// Inherited `StorageRootIdentifier` (`"store_root"`, wire code `4`).
    StoreRoot,
    /// Inherited source or active `StorageSchemaVersion` (`"source_schema_version"`, wire code `5`).
    SourceSchemaVersion,
    /// Inherited target `StorageSchemaVersion` (`"target_schema_version"`, wire code `6`).
    TargetSchemaVersion,
    /// Inherited `StorageCheckpointOperationKind` (`"checkpoint_operation"`, wire code `7`).
    CheckpointOperation,
}

/// Two-arm boundary admission return type for [`StorageInheritedProperty`].
pub type StorageInheritedPropertyAdmissionReturn =
    Result<StorageInheritedProperty, StorageDeclarationError>;

/// Closed boundary product kind discriminator framing domain-separated `KMAC256` transcripts (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageProductKind {
    /// [`super::StorageTransactionRequestProduct`] (`"transaction_request"`, wire code `1`).
    TransactionRequest,
    /// [`super::StorageTransactionResponseProduct`] (`"transaction_response"`, wire code `2`).
    TransactionResponse,
    /// [`super::SingleUseStorageCheckpointTicket`] (`"single_use_checkpoint_ticket"`, wire code `3`).
    SingleUseCheckpointTicket,
    /// [`super::StorageCheckpointRequestProduct`] (`"checkpoint_request"`, wire code `4`).
    CheckpointRequest,
    /// [`super::StorageCheckpointResponseProduct`] (`"checkpoint_response"`, wire code `5`).
    CheckpointResponse,
}

/// Two-arm boundary admission return type for [`StorageProductKind`].
pub type StorageProductKindAdmissionReturn = Result<StorageProductKind, StorageDeclarationError>;

/// Closed irreversible-effect finality classification declared on [`super::StorageDeclaration`] (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageFinalityMode {
    /// Reversed via reverse-topological compensation or checkpoint rollback (`"compensable"`, wire code `1`).
    Compensable,
    /// Reconciled and completed forward by idempotency key (`"resumable"`, wire code `2`).
    Resumable,
    /// Irreversible terminal commit (`"terminal"`, wire code `3`).
    Terminal,
}

/// Two-arm boundary admission return type for [`StorageFinalityMode`].
pub type StorageFinalityModeAdmissionReturn = Result<StorageFinalityMode, StorageDeclarationError>;

/// Closed crash-repetition and replay posture declared on [`super::StorageDeclaration`] (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageCrashRepetitionBehavior {
    /// Pure read-only snapshot idempotence (`"read_only_idempotent"`, wire code `1`).
    ReadOnlyIdempotent,
    /// Crash-consistent ACID rollback of uncommitted writes plus key-idempotent commits (`"acid_rollback_and_key_idempotent"`, wire code `2`).
    AcidRollbackAndKeyIdempotent,
}

/// Two-arm boundary admission return type for [`StorageCrashRepetitionBehavior`].
pub type StorageCrashRepetitionBehaviorAdmissionReturn =
    Result<StorageCrashRepetitionBehavior, StorageDeclarationError>;

/// Closed inner process-boundary backing classification declared on [`super::StorageDeclaration`] (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageInnerBackingKind {
    /// Zero inner filesystem or OS process-boundary backing (`"none"`, wire code `1`).
    None,
    /// Holder-scoped `filesystem-port` backing (`"scoped_filesystem"`, wire code `2`).
    ScopedFilesystem,
}

/// Two-arm boundary admission return type for [`StorageInnerBackingKind`].
pub type StorageInnerBackingKindAdmissionReturn =
    Result<StorageInnerBackingKind, StorageDeclarationError>;

/// Closed cross-slot invariant declared on [`super::StorageDeclaration`] (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageCrossSlotRelation {
    /// Every transaction request's operations conform to the declared `TableSchemaSlot` (`"transaction_operations_match_table_schema"`, wire code `1`).
    TransactionOperationsMatchTableSchema,
    /// Plaintext CAS and swarm ciphertext indices enforce isolated capacity budgets (`"separate_cas_and_ciphertext_budgets"`, wire code `2`).
    SeparateCasAndCiphertextBudgets,
    /// Single-use migration tickets match the checkpoint request's `StorageCheckpointForm` (`"migration_ticket_matches_checkpoint_form"`, wire code `3`).
    MigrationTicketMatchesCheckpointForm,
    /// Checkpointed table schemas lie within the retained schema-version range (`"checkpoint_tables_within_retained_schema_range"`, wire code `4`).
    CheckpointTablesWithinRetainedSchemaRange,
    /// Zero raw secret material and zero error objects or codes are persisted (`"zero_raw_secret_and_zero_error_persistence"`, wire code `5`).
    ZeroRawSecretAndZeroErrorPersistence,
}

/// Two-arm boundary admission return type for [`StorageCrossSlotRelation`].
pub type StorageCrossSlotRelationAdmissionReturn =
    Result<StorageCrossSlotRelation, StorageDeclarationError>;
