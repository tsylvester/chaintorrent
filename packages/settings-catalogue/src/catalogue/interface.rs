//! Public interface surface for [`super`] declaring local storage/chunk/batch/telemetry constants, named return,
//! future, and four-slot function type aliases, closed-set catalogue identifiers, and re-exported value, view,
//! receipt, request, payload, and outcome types.

use std::future::Future;
use std::pin::Pin;

use crate::error::SettingsCatalogueError;

pub use super::interface_requests::{
    ExportSettingsRequest, ImportSettingsRequest, InitializeOrReinstallRequest,
    PrepareStoreRootMigrationPlanRequest, QuerySchemaRequest, ReadConsentTraceRequest,
    ReadEffectiveSettingsRequest, RecordConsentTraceRequest, ResetSettingRequest,
    RestoreBackupRequest, SettingsCatalogueDeps, SettingsCatalogueOutcome, SettingsCatalogueParams,
    SettingsCataloguePayload, UpdateSettingRequest,
};
pub use super::interface_types::{
    ConsentDisclosureFlags, ConsentTraceBatchReceipt, ConsentTraceEventId,
    ConsentTraceEventIdConstructorParams, ConsentTraceInput, ConsentTraceInputConstructorParams,
    ConsentTraceQueryView, ConsentTraceRecord, EffectiveSettingsView, InitializeOrReinstallReceipt,
    SettingMutationReceipt, SettingsBackupId, SettingsBackupIdConstructorParams,
    SettingsDiagnosticSummary, SettingsSchemaItemView, SettingsSchemaView,
    SettingsSnapshotApplyReceipt, StoreRootMigrationPlanDescriptor, StoredSettingRecord,
    ValidatedConsentTraceEventIdParams, ValidatedSettingsBackupIdParams,
};

/// Direct secret-free `tracing` span name attached to every [`super::execute_settings_catalogue`] future.
pub const SETTINGS_CATALOGUE_SPAN_NAME: &str = "settings_catalogue.catalogue";

/// `u32` representation of `storage_port::declaration::MAX_TABLE_RECORD_VALUE_BYTES` (`4_096`).
pub const MAX_TABLE_RECORD_VALUE_BYTES_U32: u32 = 4_096;

/// Maximum UTF-8 char-boundary payload bytes per stored backup chunk row (`1.5 KiB`), ensuring even worst-case
/// `2x` JSON escaping plus record envelope fits strictly inside `MAX_TABLE_RECORD_VALUE_BYTES` (`4_096`).
pub const MAX_BACKUP_CHUNK_PAYLOAD_BYTES: usize = 1_536;

/// Maximum backup chunk rows per `MAX_SETTINGS_DOCUMENT_BYTES` (`1 MiB`) backup document (`ceil(1_048_576 / 1_533)`).
pub const MAX_BACKUP_CHUNKS_PER_DOCUMENT: u16 = 684;

/// Maximum explicit `consent_trace` rows committed in a single atomic `StorageTableId::ConsentTrace` transaction (`16`).
pub const MAX_CONSENT_TRACE_BATCH_SIZE: usize = 16;

/// Minimum admitted `ReadConsentTraceRequest::max_records` query limit (`1`).
pub const MIN_CONSENT_TRACE_QUERY_LIMIT: u16 = 1;

/// Maximum admitted `ReadConsentTraceRequest::max_records` query limit (`256`).
pub const MAX_CONSENT_TRACE_QUERY_LIMIT: u16 = 256;

/// Maximum backup manifests scanned when deriving the next monotonic [`SettingsBackupId`] (`1_024`).
pub const MAX_STORED_BACKUPS_SCAN_LIMIT: usize = 1_024;

/// Public keying slice for deterministic `InputFingerprint::from_components` derivation on mutating storage ops (`50` B).
pub const SETTINGS_CATALOGUE_FINGERPRINT_KEY: &[u8] =
    b"chaintorrent.settings-catalogue.fingerprint-key.v1";

/// Public domain customization slice for deterministic `InputFingerprint::from_components` derivation (`45` B).
pub const SETTINGS_CATALOGUE_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.settings-catalogue.storage-op.v1";

/// Two-arm boundary admission outcome for [`SettingsCatalogueOperationKind`].
pub type SettingsCatalogueOperationKindAdmissionReturn =
    Result<SettingsCatalogueOperationKind, SettingsCatalogueError>;

/// Two-arm boundary admission outcome for [`SettingsStorageRecordVersion`].
pub type SettingsStorageRecordVersionAdmissionReturn =
    Result<SettingsStorageRecordVersion, SettingsCatalogueError>;

/// Two-arm boundary admission outcome for [`SettingsStorageKeyNamespace`].
pub type SettingsStorageKeyNamespaceAdmissionReturn =
    Result<SettingsStorageKeyNamespace, SettingsCatalogueError>;

/// Two-arm constructor outcome for [`SettingsBackupId::try_new`].
pub type SettingsBackupIdReturn = Result<SettingsBackupId, SettingsCatalogueError>;

/// Two-arm constructor outcome for [`ConsentTraceEventId::try_new`].
pub type ConsentTraceEventIdReturn = Result<ConsentTraceEventId, SettingsCatalogueError>;

/// Two-arm constructor outcome for [`ConsentTraceInput::try_new`].
pub type ConsentTraceInputReturn = Result<ConsentTraceInput, SettingsCatalogueError>;

/// Direct two-arm outcome returned by [`super::execute_settings_catalogue`] with zero per-function return wrapper.
pub type SettingsCatalogueReturn = Result<SettingsCatalogueOutcome, SettingsCatalogueError>;

/// Heap-allocated `Send` future returned by [`super::execute_settings_catalogue`] borrowing `deps` for `'a`.
pub type SettingsCatalogueFuture<'a> =
    Pin<Box<dyn Future<Output = SettingsCatalogueReturn> + Send + 'a>>;

/// Standalone four-slot async function-pointer signature matching [`super::execute_settings_catalogue`].
pub type ExecuteSettingsCatalogueFn = for<'a> fn(
    &'a SettingsCatalogueDeps,
    SettingsCatalogueParams,
    SettingsCataloguePayload,
) -> SettingsCatalogueFuture<'a>;

/// Closed identifier enumerating all eleven transactional settings-catalogue operations (`1_u8..=11_u8`).
///
/// # Examples
///
/// ```
/// // Covers: ST-01, ST-05, IC-04, BRANCH-CLOSED-SET-ORDER, BRANCH-CATALOGUE-IDENTIFIER-SPELLING-WIRE-CODE-AND-PROJECTIONS, BRANCH-CATALOGUE-IDENTIFIER-ADMISSION-VALID, BRANCH-CATALOGUE-IDENTIFIER-ADMISSION-UNKNOWN
/// // Contract: SettingsCatalogueOperationKind orders all 11 variants with nonzero wire codes 1..=11, classifies read-only vs mutating and baseline IPC authority tier, round-trips names and wire codes, and refuses unknown inputs.
/// // Arrange: SettingsCatalogueOperationKind::ALL, valid name "restore_backup", valid wire code 1, and invalid inputs "unknown" and 0.
/// // Act: inspect name(), wire_code(), is_read_only(), baseline_ipc_authority_tier(), try_from_name(), and try_from_wire_code().
/// // Assert: QuerySchema is read-only under ControlPrincipal (code 1), RestoreBackup requires ControlPrincipalWithLocalPresence (code 8), and unknown inputs fail with InvalidIdentifierSpelling.
/// use ipc_port::declaration::IpcCallerAuthorityTier;
/// use settings_catalogue::catalogue::SettingsCatalogueOperationKind;
/// use settings_catalogue::error::{
///     SettingsCatalogueErrorCause, SettingsDocumentParseFailureKind,
/// };
///
/// // Arrange
/// let all = SettingsCatalogueOperationKind::ALL;
///
/// // Act
/// let admitted_name = SettingsCatalogueOperationKind::try_from_name("restore_backup")?;
/// let admitted_code = SettingsCatalogueOperationKind::try_from_wire_code(1)?;
/// let bad_name = SettingsCatalogueOperationKind::try_from_name("unknown")
///     .expect_err("unknown must fail");
/// let bad_code = SettingsCatalogueOperationKind::try_from_wire_code(0)
///     .expect_err("0 must fail");
///
/// // Assert
/// assert_eq!(all.len(), 11);
/// assert!(all[0].is_read_only());
/// assert_eq!(all[0].baseline_ipc_authority_tier(), IpcCallerAuthorityTier::ControlPrincipal);
/// assert_eq!(admitted_code, SettingsCatalogueOperationKind::QuerySchema);
/// assert_eq!(admitted_name, SettingsCatalogueOperationKind::RestoreBackup);
/// assert!(!admitted_name.is_read_only());
/// assert_eq!(
///     admitted_name.baseline_ipc_authority_tier(),
///     IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
/// );
/// assert_eq!(
///     bad_name.cause(),
///     &SettingsCatalogueErrorCause::DocumentParseFailure {
///         kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
///         setting: None,
///     }
/// );
/// assert_eq!(bad_code.cause(), bad_name.cause());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsCatalogueOperationKind {
    /// Surface-identical schema introspection (`"query_schema"`, wire code `1`).
    QuerySchema,
    /// Surface-identical effective settings and diagnostics read (`"read_effective_settings"`, wire code `2`).
    ReadEffectiveSettings,
    /// First-run initialization or override-preserving reinstall (`"initialize_or_reinstall"`, wire code `3`).
    InitializeOrReinstall,
    /// Single-setting admitted update with backup-before-apply (`"update_setting"`, wire code `4`).
    UpdateSetting,
    /// Single-setting reset to default with backup-before-apply (`"reset_setting"`, wire code `5`).
    ResetSetting,
    /// Secret-free V1 JSON export (`"export_settings"`, wire code `6`).
    ExportSettings,
    /// Validated V1 JSON import with backup-before-apply (`"import_settings"`, wire code `7`).
    ImportSettings,
    /// Exact backup restore replacing active settings (`"restore_backup"`, wire code `8`).
    RestoreBackup,
    /// Reversible `ST-02` store-root migration plan preparation (`"prepare_store_root_migration_plan"`, wire code `9`).
    PrepareStoreRootMigrationPlan,
    /// Atomic batch recording of explicit `SI-19`/`SI-20` `consent_trace` rows (`"record_consent_trace"`, wire code `10`).
    RecordConsentTrace,
    /// Paginated chronological `consent_trace` read (`"read_consent_trace"`, wire code `11`).
    ReadConsentTrace,
}

/// Closed additive record-payload version stored in `PrincipalScopedMetadataRecordView::canonical_data_bytes` (`IC-04`, `SI-17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsStorageRecordVersion {
    /// Initial V1 secret-free JSON storage row envelope (`"v1"`, wire code `1`).
    V1,
}

/// Closed non-zero key-namespace prefix partitioning `StorageTableKeyView::Bytes64Key` rows across `Settings` and `ConsentTrace` (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsStorageKeyNamespace {
    /// Active persisted setting row in `StorageTableId::Settings` (`"active_setting_entry"`, wire code `1`).
    ActiveSettingEntry,
    /// Pre-apply backup manifest row in `StorageTableId::Settings` (`"backup_manifest"`, wire code `2`).
    BackupManifest,
    /// Pre-apply backup JSON chunk row in `StorageTableId::Settings` (`"backup_chunk"`, wire code `3`).
    BackupChunk,
    /// Durable chronological `consent_trace` audit row in `StorageTableId::ConsentTrace` (`"consent_trace_entry"`, wire code `4`).
    ConsentTraceEntry,
}
