//! Validated owned value objects, constructor parameters, persisted record views, schema/diagnostic projections,
//! and operation receipts for [`super`] (`ST-01`–`ST-08`, `SI-17`, `SI-19`, `SI-20`, `IC-04`, `RO-05`, `RO-07`, `PCN-CACHE-ONLY-MODE`).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::FencingToken;
use ipc_port::declaration::IpcCallerAuthorityTier;
use platform_paths_port::declaration::{StoreRootKind, StoreRootRelocationMode};
use protocol_products::deployment_identity::PrincipalId;
use storage_port::declaration::{
    StorageCheckpointForm, StorageCheckpointResponseView, StorageRootIdentifier,
    StorageSchemaVersion,
};

use crate::admission::{SettingValue, ValidatedStoreRootPath, ValidatedStoreRootSet};
use crate::declaration::{
    BandwidthLimitDescriptor, ConsentItemIdentifier, ConsentTraceOperationKind,
    IdleCpuLimitDescriptor, SettingApplyModeIdentifier, SettingCatalogueEntry, SettingDefaultValue,
    SettingIdentifier, SettingScopeIdentifier, SettingsDocumentVersion, SettingsSurfaceIdentifier,
};
use crate::document_codec::{SettingsDocumentMetadata, SettingsDocumentTimestamp};

use super::interface::SettingsStorageRecordVersion;

/// Boundary constructor parameters validated by [`SettingsBackupId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsBackupIdConstructorParams {
    /// Non-zero monotonic backup identifier (`>= 1`).
    pub id: u64,
}

/// Typed infallible constructor parameters for [`SettingsBackupId::from_nonzero`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedSettingsBackupIdParams {
    /// Validated non-zero monotonic backup identifier.
    pub id: NonZeroU64,
}

/// Validated non-zero monotonic `ST-04` settings backup identifier (`>= 1`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03@v2, ST-04, IC-04, BRANCH-BACKUP-ID-ZERO-REFUSED, BRANCH-BACKUP-ID-VALID-NEXT-AND-KEYS
/// // Contract: SettingsBackupId refuses 0_u64, admits >= 1 via try_new and from_nonzero, advances monotonically via checked_next, and encodes disjoint Bytes64Key manifest and chunk keys.
/// // Arrange: 0_u64, NonZeroU64(7), and StorageSchemaVersion::V1.
/// // Act: construct via try_new and from_nonzero, call checked_next, encode manifest and chunk keys, and format via Display.
/// // Assert: 0_u64 fails with UnexpectedFieldType; valid id equals from_nonzero, checked_next yields 8, keys carry namespace prefixes 2 and 3, and Display renders "7".
/// use std::num::NonZeroU64;
/// use settings_catalogue::catalogue::{
///     SettingsBackupId, SettingsBackupIdConstructorParams, SettingsStorageKeyNamespace,
///     ValidatedSettingsBackupIdParams,
/// };
/// use settings_catalogue::error::{
///     SettingsCatalogueErrorCause, SettingsDocumentParseFailureKind,
/// };
/// use storage_port::declaration::{StorageSchemaVersion, StorageTableKeyView};
///
/// // Arrange
/// let nz = NonZeroU64::new(7).expect("7 is non-zero");
///
/// // Act
/// let zero_err = SettingsBackupId::try_new(SettingsBackupIdConstructorParams { id: 0 })
///     .expect_err("zero backup id must fail");
/// let from_try = SettingsBackupId::try_new(SettingsBackupIdConstructorParams { id: 7 })?;
/// let from_nz = SettingsBackupId::from_nonzero(ValidatedSettingsBackupIdParams { id: nz });
/// let next = from_try.checked_next().expect("7 + 1 fits in u64");
/// let manifest_key = from_try.to_manifest_key(StorageSchemaVersion::V1);
/// let chunk_key = from_try.to_chunk_key(StorageSchemaVersion::V1, 0);
///
/// // Assert
/// assert_eq!(
///     zero_err.cause(),
///     &SettingsCatalogueErrorCause::DocumentParseFailure {
///         kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
///         setting: None,
///     }
/// );
/// assert_eq!(from_try, from_nz);
/// assert_eq!(from_try.get(), 7);
/// assert_eq!(from_try.nonzero(), nz);
/// assert_eq!(next.get(), 8);
/// assert_eq!(from_try.to_string(), "7");
/// let StorageTableKeyView::Bytes64Key(m) = manifest_key else {
///     panic!("expected Bytes64Key manifest encoding");
/// };
/// let StorageTableKeyView::Bytes64Key(c) = chunk_key else {
///     panic!("expected Bytes64Key chunk encoding");
/// };
/// assert_eq!(m[0], SettingsStorageKeyNamespace::BackupManifest.wire_code());
/// assert_eq!(c[0], SettingsStorageKeyNamespace::BackupChunk.wire_code());
/// assert_ne!(m, c);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsBackupId {
    pub(super) id: NonZeroU64,
}

/// Boundary constructor parameters validated by [`ConsentTraceEventId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsentTraceEventIdConstructorParams {
    /// Validated caller-supplied non-zero Unix millisecond timestamp.
    pub recorded_at_unix_millis: SettingsDocumentTimestamp,
    /// Non-zero monotonic sequence within the timestamp (`>= 1`).
    pub sequence: u64,
}

/// Typed infallible constructor parameters for [`ConsentTraceEventId::from_validated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedConsentTraceEventIdParams {
    /// Validated caller-supplied non-zero Unix millisecond timestamp.
    pub recorded_at_unix_millis: SettingsDocumentTimestamp,
    /// Validated non-zero monotonic event sequence.
    pub sequence: NonZeroU64,
}

/// Chronologically ordered durable `consent_trace` event identifier (`SI-19`, `SI-20`, `ST-05`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03@v2, ST-05, SI-19, SI-20, BRANCH-CONSENT-EVENT-ID-ZERO-SEQUENCE-REFUSED, BRANCH-CONSENT-EVENT-ID-VALID-AND-STORAGE-KEY
/// // Contract: ConsentTraceEventId refuses sequence == 0, admits >= 1 via try_new and from_validated, and encodes chronological ConsentTraceEntry Bytes64Key keys.
/// // Arrange: a valid SettingsDocumentTimestamp, sequence 0, and NonZeroU64(3).
/// // Act: construct via try_new and from_validated, encode storage key, and format via Display.
/// // Assert: sequence 0 fails with UnexpectedFieldType; valid event id matches from_validated, key starts with ConsentTraceEntry wire_code 4, and Display renders timestamp and sequence.
/// use std::num::NonZeroU64;
/// use settings_catalogue::catalogue::{
///     ConsentTraceEventId, ConsentTraceEventIdConstructorParams, SettingsStorageKeyNamespace,
///     ValidatedConsentTraceEventIdParams,
/// };
/// use settings_catalogue::document_codec::{
///     SettingsDocumentTimestamp, ValidatedSettingsDocumentTimestampParams,
/// };
/// use settings_catalogue::error::{
///     SettingsCatalogueErrorCause, SettingsDocumentParseFailureKind,
/// };
/// use storage_port::declaration::{StorageSchemaVersion, StorageTableKeyView};
///
/// // Arrange
/// let ts = SettingsDocumentTimestamp::from_nonzero(ValidatedSettingsDocumentTimestampParams {
///     unix_millis: NonZeroU64::new(1_700_000_000_000).expect("non-zero"),
/// });
/// let seq = NonZeroU64::new(3).expect("non-zero");
///
/// // Act
/// let zero_err = ConsentTraceEventId::try_new(ConsentTraceEventIdConstructorParams {
///     recorded_at_unix_millis: ts,
///     sequence: 0,
/// })
/// .expect_err("zero sequence must fail");
/// let from_try = ConsentTraceEventId::try_new(ConsentTraceEventIdConstructorParams {
///     recorded_at_unix_millis: ts,
///     sequence: 3,
/// })?;
/// let from_val = ConsentTraceEventId::from_validated(ValidatedConsentTraceEventIdParams {
///     recorded_at_unix_millis: ts,
///     sequence: seq,
/// });
/// let key = from_try.to_storage_key(StorageSchemaVersion::V1);
///
/// // Assert
/// assert_eq!(
///     zero_err.cause(),
///     &SettingsCatalogueErrorCause::DocumentParseFailure {
///         kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
///         setting: None,
///     }
/// );
/// assert_eq!(from_try, from_val);
/// assert_eq!(from_try.recorded_at_unix_millis(), ts);
/// assert_eq!(from_try.sequence(), 3);
/// assert_eq!(from_try.to_string(), "1700000000000:3");
/// let StorageTableKeyView::Bytes64Key(bytes) = key else {
///     panic!("expected Bytes64Key");
/// };
/// assert_eq!(bytes[0], SettingsStorageKeyNamespace::ConsentTraceEntry.wire_code());
/// assert_eq!(bytes[1], StorageSchemaVersion::V1.wire_code());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsentTraceEventId {
    pub(super) recorded_at_unix_millis: SettingsDocumentTimestamp,
    pub(super) sequence: NonZeroU64,
}

/// Closed `SI-19`/`SI-20` presentation and user-action disclosure flags attached to every `consent_trace` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsentDisclosureFlags {
    /// Whether the disclosure or prompt was presented to the user.
    pub shown: bool,
    /// Whether the user explicitly acted on or confirmed the item.
    pub acted: bool,
}

/// Boundary constructor parameters validated by [`ConsentTraceInput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentTraceInputConstructorParams {
    /// Audited `consent_trace` operation kind.
    pub operation: ConsentTraceOperationKind,
    /// Optional linked catalogue setting (must match `consent_item.linked_setting()`).
    pub setting: Option<SettingIdentifier>,
    /// Setting scope (`machine`, `identity`, or `project`).
    pub scope: SettingScopeIdentifier,
    /// Target `SI-19`/`SI-20` consent item identifier.
    pub consent_item: ConsentItemIdentifier,
    /// Optional previous secret-free setting value.
    pub old_value: Option<SettingValue>,
    /// Optional new secret-free setting value.
    pub new_value: Option<SettingValue>,
    /// Presentation and action disclosure flags.
    pub flags: ConsentDisclosureFlags,
}

/// Validated input for recording an explicit durable `consent_trace` entry (`SI-19`, `SI-20`, `ST-05`, `PCN-CACHE-ONLY-MODE`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03@v2, ST-05, SI-19, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-CONSENT-TRACE-INPUT-RESERVED-ACCOUNT-LINK-ACTED-REFUSED, BRANCH-CONSENT-TRACE-INPUT-COHERENCE-REFUSED, BRANCH-CONSENT-TRACE-INPUT-VALID
/// // Contract: ConsentTraceInput::try_new admits coherent consent inputs (including shown-not-acted AccountLink), refuses acted AccountLink with ReservedUnavailableConsentItem, and refuses setting/scope/value-domain mismatches.
/// // Arrange: valid shown-not-acted AccountLink input, invalid acted AccountLink input, and mismatched setting/value-domain input.
/// // Act: invoke ConsentTraceInput::try_new on all three candidates.
/// // Assert: shown-not-acted AccountLink returns Ok exposing matching accessors; acted AccountLink fails with ReservedUnavailableConsentItem; mismatched setting fails with ConstraintViolation(ValueDomainMismatch).
/// use settings_catalogue::admission::SettingValue;
/// use settings_catalogue::catalogue::{
///     ConsentDisclosureFlags, ConsentTraceInput, ConsentTraceInputConstructorParams,
/// };
/// use settings_catalogue::declaration::{
///     ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
///     SettingValueDomainKind,
/// };
/// use settings_catalogue::error::{
///     SettingsCatalogueErrorCause, SettingsConstraintViolationKind,
/// };
///
/// // Arrange
/// let shown_params = ConsentTraceInputConstructorParams {
///     operation: ConsentTraceOperationKind::InstallConsent,
///     setting: Some(SettingIdentifier::ConsentWebsiteAccountLink),
///     scope: SettingScopeIdentifier::Identity,
///     consent_item: ConsentItemIdentifier::AccountLink,
///     old_value: None,
///     new_value: None,
///     flags: ConsentDisclosureFlags {
///         shown: true,
///         acted: false,
///     },
/// };
/// let acted_params = ConsentTraceInputConstructorParams {
///     operation: ConsentTraceOperationKind::InstallConsent,
///     setting: Some(SettingIdentifier::ConsentWebsiteAccountLink),
///     scope: SettingScopeIdentifier::Identity,
///     consent_item: ConsentItemIdentifier::AccountLink,
///     old_value: None,
///     new_value: None,
///     flags: ConsentDisclosureFlags {
///         shown: true,
///         acted: true,
///     },
/// };
/// let mismatch_params = ConsentTraceInputConstructorParams {
///     operation: ConsentTraceOperationKind::InstallConsent,
///     setting: Some(SettingIdentifier::CacheOnlyMode),
///     scope: SettingScopeIdentifier::Machine,
///     consent_item: ConsentItemIdentifier::AutomaticGrantRequests,
///     old_value: None,
///     new_value: Some(SettingValue::BooleanToggle(true)),
///     flags: ConsentDisclosureFlags {
///         shown: true,
///         acted: true,
///     },
/// };
///
/// // Act
/// let shown_account_link = ConsentTraceInput::try_new(shown_params)?;
/// let acted_account_link = ConsentTraceInput::try_new(acted_params)
///     .expect_err("acted AccountLink must fail closed");
/// let mismatch = ConsentTraceInput::try_new(mismatch_params)
///     .expect_err("mismatched linked_setting must fail closed");
///
/// // Assert
/// assert_eq!(shown_account_link.consent_item(), ConsentItemIdentifier::AccountLink);
/// assert_eq!(shown_account_link.flags(), ConsentDisclosureFlags { shown: true, acted: false });
/// assert_eq!(
///     acted_account_link.cause(),
///     &SettingsCatalogueErrorCause::ReservedUnavailableConsentItem {
///         setting: SettingIdentifier::ConsentWebsiteAccountLink,
///         consent_item: ConsentItemIdentifier::AccountLink,
///     }
/// );
/// assert_eq!(
///     mismatch.cause(),
///     &SettingsCatalogueErrorCause::ConstraintViolation {
///         setting: SettingIdentifier::CacheOnlyMode,
///         violation: SettingsConstraintViolationKind::ValueDomainMismatch,
///         expected_domain: Some(SettingValueDomainKind::BooleanToggle),
///         bound_field: None,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentTraceInput {
    pub(super) operation: ConsentTraceOperationKind,
    pub(super) setting: Option<SettingIdentifier>,
    pub(super) scope: SettingScopeIdentifier,
    pub(super) consent_item: ConsentItemIdentifier,
    pub(super) old_value: Option<SettingValue>,
    pub(super) new_value: Option<SettingValue>,
    pub(super) flags: ConsentDisclosureFlags,
}

/// Durable secret-free `consent_trace` audit record persisted in `StorageTableId::ConsentTrace` (`SI-19`, `SI-20`, `ST-05`, `PCN-CACHE-ONLY-MODE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentTraceRecord {
    /// Chronologically ordered event identifier.
    pub event_id: ConsentTraceEventId,
    /// Storage table schema version under which this record was persisted.
    pub schema_version: StorageSchemaVersion,
    /// Additive payload record version (`SettingsStorageRecordVersion::V1`).
    pub record_version: SettingsStorageRecordVersion,
    /// Control surface where the operation entered.
    pub surface: SettingsSurfaceIdentifier,
    /// Optional authenticated control principal performing the action.
    pub principal: Option<PrincipalId>,
    /// Optional target catalogue setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Setting scope (`machine`, `identity`, or `project`).
    pub scope: SettingScopeIdentifier,
    /// Optional linked `SI-19`/`SI-20` consent item identifier.
    pub consent_item: Option<ConsentItemIdentifier>,
    /// Optional prior secret-free setting value.
    pub old_value: Option<SettingValue>,
    /// Optional replacement secret-free setting value.
    pub new_value: Option<SettingValue>,
    /// Audited consent-trace operation classification.
    pub operation: ConsentTraceOperationKind,
    /// Presentation and action disclosure flags.
    pub flags: ConsentDisclosureFlags,
    /// Validated caller-supplied non-zero Unix millisecond timestamp.
    pub recorded_at_unix_millis: SettingsDocumentTimestamp,
}

/// Typed persisted row view for one setting in `StorageTableId::Settings` (`IC-04`, `ST-01`, `ST-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSettingRecord {
    /// Target catalogue setting identifier.
    pub setting: SettingIdentifier,
    /// Authoritative setting scope.
    pub scope: SettingScopeIdentifier,
    /// Authoritative lifecycle apply mode.
    pub apply_mode: SettingApplyModeIdentifier,
    /// Storage schema version under which this row was persisted.
    pub schema_version: StorageSchemaVersion,
    /// Additive payload record version (`SettingsStorageRecordVersion::V1`).
    pub record_version: SettingsStorageRecordVersion,
    /// Whether this persisted value is an explicit user override preserved across reinstalls (`ST-07`).
    pub is_user_override: bool,
    /// Secret-free catalogue default value for this setting.
    pub default_value: SettingDefaultValue,
    /// Optional persisted effective setting value (`None` when unstored and falling back to `default_value`).
    pub effective_value: Option<SettingValue>,
    /// Last control surface that wrote this setting row.
    pub last_changed_surface: SettingsSurfaceIdentifier,
    /// Optional acting principal that last wrote this setting row.
    pub last_changed_principal: Option<PrincipalId>,
    /// Validated caller-supplied non-zero Unix millisecond timestamp of last update.
    pub updated_at_unix_millis: SettingsDocumentTimestamp,
}

/// Surface-identical schema item view projected from [`SettingCatalogueEntry`] (`ST-01`, `ST-05`, `ST-06`, `ST-08`, `SI-19`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsSchemaItemView {
    /// Authoritative unified catalogue metadata entry.
    pub entry: SettingCatalogueEntry,
    /// Required least-authority `XA-02` IPC caller tier.
    pub required_ipc_authority_tier: IpcCallerAuthorityTier,
    /// Secret-free typed catalogue default value.
    pub default_value: SettingDefaultValue,
    /// Whether this setting is editable in MVP surfaces (`false` for `ConsentWebsiteAccountLink`).
    pub is_editable_in_mvp: bool,
    /// Whether this setting is presented during install/onboarding.
    pub shown_at_install: bool,
    /// Whether mutating this setting requires a daemon restart.
    pub requires_daemon_restart: bool,
    /// Whether mutating this setting requires a reversible `ST-02` migration job.
    pub requires_migration_job: bool,
    /// Relocation mode for `ST-02` store-root settings, or `None` for non-store-root settings.
    pub store_root_relocation_mode: Option<StoreRootRelocationMode>,
}

/// Surface-identical schema introspection view returned identically across CLI, desktop, VS Code, and IPC (`ST-01`, `ST-05`, `IC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsSchemaView {
    /// Supported additive JSON settings document version (`V1`).
    pub document_version: SettingsDocumentVersion,
    /// Active storage table schema version.
    pub storage_schema_version: StorageSchemaVersion,
    /// Total declared settings in the unified catalogue (`SETTINGS_CATALOGUE_COUNT` = `70`).
    pub total_declared_settings: usize,
    /// All ten declared `SI-19`/`SI-20` consent items including reserved unavailable `AccountLink`.
    pub consent_items: BTreeSet<ConsentItemIdentifier>,
    /// All six `ST-02` repointable store-root settings matching `StoreRootKind::ALL`.
    pub store_root_settings: BTreeSet<SettingIdentifier>,
    /// Filtered catalogue schema items in strictly ascending `SettingIdentifier::ALL` order.
    pub items: Vec<SettingsSchemaItemView>,
}

/// Secret-free `RO-05`/`RO-07`/`IC-04` diagnostic summary over the effective settings registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDiagnosticSummary {
    /// Active storage table schema version.
    pub active_schema_version: StorageSchemaVersion,
    /// Total declared settings in the unified catalogue (`70`).
    pub declared_setting_count: usize,
    /// Number of persisted setting rows currently stored in `StorageTableId::Settings`.
    pub stored_record_count: usize,
    /// Number of persisted setting rows marked `is_user_override == true`.
    pub user_override_count: usize,
    /// Effective `PCN-CACHE-ONLY-MODE` state.
    pub cache_only_mode: bool,
    /// Active `RO-07` upload bandwidth limit descriptor.
    pub upload_bandwidth_limit: BandwidthLimitDescriptor,
    /// Active `RO-07` idle-CPU limit descriptor.
    pub idle_cpu_limit: IdleCpuLimitDescriptor,
    /// Count of `ST-02` store roots configured in persisted storage (`0..=6`).
    pub configured_store_root_count: usize,
    /// Whether any persisted user override requires a daemon restart.
    pub pending_restart_required: bool,
}

/// Surface-identical secret-free effective settings registry view (`ST-01`, `ST-05`, `ST-07`, `RO-05`, `RO-07`, `PCN-CACHE-ONLY-MODE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveSettingsView {
    /// Persisted setting records merged with optional caller filter.
    pub entries: BTreeMap<SettingIdentifier, StoredSettingRecord>,
    /// Complete or filtered secret-free catalogue default values.
    pub defaults: BTreeMap<SettingIdentifier, SettingDefaultValue>,
    /// Secret-free diagnostic summary.
    pub diagnostics: SettingsDiagnosticSummary,
}

/// Receipt returned by `InitializeOrReinstall` reporting preserved user overrides and initial consents (`ST-07`, `SI-17`, `SI-19`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitializeOrReinstallReceipt {
    /// Active storage schema version activated or retained.
    pub active_schema_version: StorageSchemaVersion,
    /// Existing user-overridden settings preserved untouched across reinstall (`ST-07`, `SI-17`).
    pub preserved_override_settings: BTreeSet<SettingIdentifier>,
    /// Count of absent default rows initialized during this operation.
    pub initialized_default_count: usize,
    /// Count of onboarding overrides applied to non-overridden settings.
    pub applied_onboarding_override_count: usize,
    /// Count of `consent_trace` audit rows durably recorded.
    pub recorded_consent_trace_count: usize,
    /// Effective `PCN-CACHE-ONLY-MODE` state after initialization.
    pub effective_cache_only_mode: bool,
    /// Whether any applied onboarding override requires a daemon restart.
    pub requires_daemon_restart: bool,
    /// Whether any applied onboarding override requires a store-root migration job.
    pub requires_migration_job: bool,
}

/// Receipt returned by `UpdateSetting` and `ResetSetting` (`ST-01`–`ST-07`, `SI-19`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingMutationReceipt {
    /// Target catalogue setting mutated or reset.
    pub setting: SettingIdentifier,
    /// Authoritative setting scope.
    pub scope: SettingScopeIdentifier,
    /// Authoritative lifecycle apply mode.
    pub apply_mode: SettingApplyModeIdentifier,
    /// Pre-apply backup identifier persisted ahead of mutation, if prior rows existed.
    pub pre_apply_backup_id: Option<SettingsBackupId>,
    /// Durable `consent_trace` event identifier recording this change.
    pub consent_trace_event_id: ConsentTraceEventId,
    /// Optional prior effective setting value before mutation.
    pub old_value: Option<SettingValue>,
    /// New persisted effective setting value.
    pub new_value: SettingValue,
    /// Effective `PCN-CACHE-ONLY-MODE` state after mutation.
    pub effective_cache_only_mode: bool,
    /// Whether applying this change requires a daemon restart.
    pub requires_daemon_restart: bool,
    /// Whether applying this change requires an `ST-02` store-root migration job.
    pub requires_migration_job: bool,
}

/// Receipt returned by `ImportSettings` and `RestoreBackup` (`ST-04`, `ST-05`, `SI-17`, `IC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsSnapshotApplyReceipt {
    /// Validated V1 JSON settings document header metadata.
    pub document_metadata: SettingsDocumentMetadata,
    /// Count of admitted setting entries persisted.
    pub applied_entry_count: usize,
    /// Count of stale active overrides deleted during exact backup restore (`0` on import).
    pub removed_override_count: usize,
    /// Optional pre-apply safety backup identifier persisted ahead of applying changes.
    pub pre_apply_backup_id: Option<SettingsBackupId>,
    /// Source backup identifier on `RestoreBackup`, or `None` on `ImportSettings`.
    pub restored_from_backup_id: Option<SettingsBackupId>,
    /// Durable `consent_trace` event identifier recording this operation.
    pub consent_trace_event_id: ConsentTraceEventId,
    /// Effective `PCN-CACHE-ONLY-MODE` state after applying the snapshot.
    pub effective_cache_only_mode: bool,
    /// Whether applying this snapshot requires a daemon restart.
    pub requires_daemon_restart: bool,
    /// Whether applying this snapshot requires an `ST-02` store-root migration job.
    pub requires_migration_job: bool,
}

/// Reversible, lease-fenced `ST-02`/`SI-17` store-root migration plan returned by `PrepareStoreRootMigrationPlan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreRootMigrationPlanDescriptor {
    /// Repointed `ST-02` store-root setting identifier.
    pub setting: SettingIdentifier,
    /// Platform-paths `ST-02` store-root kind.
    pub store_root_kind: StoreRootKind,
    /// Bijectively mapped `storage-port` store-root identifier.
    pub storage_root: StorageRootIdentifier,
    /// Relocation mode (`OnlineMigrationJob` vs `RequiresDaemonRestart`).
    pub relocation_mode: StoreRootRelocationMode,
    /// Previous validated absolute store-root path.
    pub source_path: ValidatedStoreRootPath,
    /// Target validated absolute store-root path.
    pub target_path: ValidatedStoreRootPath,
    /// Validated pairwise-distinct six-store-root set after repointing.
    pub effective_store_roots: ValidatedStoreRootSet,
    /// Authoritative lease fencing token guarding the prepared migration.
    pub fencing_token: FencingToken,
    /// Source storage schema version before migration.
    pub source_schema_version: StorageSchemaVersion,
    /// Target storage schema version prepared for migration.
    pub target_schema_version: StorageSchemaVersion,
    /// Executed `PrepareMigration` checkpoint form.
    pub prepared_checkpoint_form: StorageCheckpointForm,
    /// Paired `CommitMigration` checkpoint form for cutover.
    pub commit_checkpoint_form: StorageCheckpointForm,
    /// Paired `RollbackCheckpoint` checkpoint form for clean reversal.
    pub rollback_checkpoint_form: StorageCheckpointForm,
    /// Decoded `storage-port` checkpoint preparation receipt.
    pub checkpoint_receipt: StorageCheckpointResponseView,
    /// Optional pre-migration settings backup identifier.
    pub pre_migration_backup_id: Option<SettingsBackupId>,
    /// Durable `consent_trace` event identifier recording `RepointStoreRoot`.
    pub consent_trace_event_id: ConsentTraceEventId,
    /// Whether completing this store-root relocation requires a daemon restart.
    pub requires_daemon_restart: bool,
}

/// Receipt returned by `RecordConsentTrace` (`SI-19`, `SI-20`, `ST-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentTraceBatchReceipt {
    /// Durably committed `consent_trace` records in chronological order.
    pub recorded_events: Vec<ConsentTraceRecord>,
}

/// Query view returned by `ReadConsentTrace` identical across all four control surfaces (`SI-19`, `SI-20`, `ST-05`, `RO-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentTraceQueryView {
    /// Matching `consent_trace` records in strictly ascending `(recorded_at_unix_millis, sequence)` order.
    pub events: Vec<ConsentTraceRecord>,
    /// `true` when additional matching rows exist beyond the requested `max_records` page limit.
    pub truncated: bool,
}
