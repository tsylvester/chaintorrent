//! Four-slot standalone contract types (`SettingsCatalogueDeps`, `SettingsCatalogueParams`, all eleven typed
//! request payloads, closed `SettingsCataloguePayload`, and closed `SettingsCatalogueOutcome`) for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use clock_port::declaration::ClockTimestampProduct;
use ipc_port::declaration::{IpcCallerAuthorityTier, IpcPresenceConfirmationSurface};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};
use storage_port::call::{StorageCallDeps, StorageCallFn};
use storage_port::declaration::{STORAGE_BYTES64_WIDTH, StorageIdentifier, StorageSchemaVersion};

use crate::admission::{
    AdmitSettingsMutationFn, ProposedSettingUpdate, ProposedSettingsSnapshot, SettingValue,
    SettingsAdmissionDeps, SettingsAdmissionPolicyContext, ValidatedStoreRootPath,
};
use crate::declaration::{
    ConsentItemIdentifier, SettingCategoryIdentifier, SettingExposureIdentifier, SettingIdentifier,
    SettingsSurfaceIdentifier,
};
use crate::document_codec::{
    EncodedSettingsDocument, ImportSettingsDocumentFn, ImportSettingsDocumentPayload,
    SettingsDocumentByteCeiling, SettingsDocumentKind,
};
use crate::error::SettingsSingleUseRecoveryInput;

use super::interface_types::{
    ConsentDisclosureFlags, ConsentTraceBatchReceipt, ConsentTraceInput, ConsentTraceQueryView,
    EffectiveSettingsView, InitializeOrReinstallReceipt, SettingMutationReceipt, SettingsBackupId,
    SettingsSchemaView, SettingsSnapshotApplyReceipt, StoreRootMigrationPlanDescriptor,
};

/// Four-slot dependency bundle for [`super::execute_settings_catalogue`] holding strictly the collaborators invoked
/// across its branches (zero unused handles; timestamps arrive in [`SettingsCatalogueParams`]).
#[derive(Clone, Debug)]
pub struct SettingsCatalogueDeps {
    /// Registered `storage-port` collaborator table forwarded to [`Self::call_storage`].
    pub storage_call_deps: StorageCallDeps,
    /// Injected `storage-port` family call entrypoint (`call_storage`).
    pub call_storage: StorageCallFn,
    /// Pure pre-effect settings admission dependency bundle.
    pub admission_deps: SettingsAdmissionDeps,
    /// Injected fail-closed settings admission function (`admit_settings_mutation`).
    pub admit_settings_mutation: AdmitSettingsMutationFn,
    /// Injected secret-free JSON settings document importer (`import_settings_document`).
    pub import_document: ImportSettingsDocumentFn,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, descriptor-only `Debug`) four-slot
/// execution parameters for [`super::execute_settings_catalogue`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SettingsCatalogueParams {
    /// Target `storage-port` member identifier resolved in [`SettingsCatalogueDeps::storage_call_deps`].
    pub storage_identifier: StorageIdentifier,
    /// Active storage table schema version (`StorageSchemaVersion::V1`).
    pub schema_version: StorageSchemaVersion,
    /// Closed `PrincipalIdFormDescriptor` parameterizing `Settings` and `ConsentTrace` tables.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Narrowed non-`SagaRun` execution stage idempotency key (`ExecutionStageIdempotencyKey`).
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Optional active lease fencing token for lease-fenced mutations or migration checks.
    pub fencing_token: Option<FencingToken>,
    /// Caller-supplied validated `clock-port` `WallClock` timestamp product stamping persisted records.
    pub timestamp_product: ClockTimestampProduct,
    /// Validated baseline admission policy context.
    pub policy_context: SettingsAdmissionPolicyContext,
    /// Control surface entering this operation (`Cli`, `Desktop`, `VscodeExtension`, or `Ipc`).
    pub surface: SettingsSurfaceIdentifier,
    /// Declared IPC caller authority tier.
    pub authority_tier: IpcCallerAuthorityTier,
    /// Optional authenticated control principal validated against `principal_id_form`.
    pub principal: Option<PrincipalId>,
    /// Optional daemon-owned interactive `XA-02` presence confirmation surface.
    pub confirmation_surface: Option<IpcPresenceConfirmationSurface>,
    /// Optional move-only single-use proof (`PresenceConfirmationNonce` or `StoreRootMigrationTicket`) recovered on refusal.
    pub presence_proof: Option<SettingsSingleUseRecoveryInput>,
}

/// Request payload for `SettingsCatalogueOperationKind::QuerySchema`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuerySchemaRequest {
    /// Optional category filter restricting returned schema items.
    pub category_filter: Option<SettingCategoryIdentifier>,
    /// Optional exposure-tier filter restricting returned schema items.
    pub exposure_filter: Option<SettingExposureIdentifier>,
}

/// Request payload for `SettingsCatalogueOperationKind::ReadEffectiveSettings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadEffectiveSettingsRequest {
    /// Optional subset of settings to return in `entries` and `defaults`.
    pub filter_settings: Option<BTreeSet<SettingIdentifier>>,
}

/// Request payload for `SettingsCatalogueOperationKind::InitializeOrReinstall`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitializeOrReinstallRequest {
    /// Initial default values written for absent settings (`is_user_override: false`).
    pub default_values: BTreeMap<SettingIdentifier, SettingValue>,
    /// Onboarding override snapshot applied only to settings without an existing `is_user_override == true` record (`ST-07`).
    pub onboarding_overrides: ProposedSettingsSnapshot,
    /// Bounded (`0..=MAX_CONSENT_TRACE_BATCH_SIZE`) initial `SI-19`/`SI-20` consent-trace records.
    pub initial_consents: Vec<ConsentTraceInput>,
    /// Non-regressive target storage schema version (`>= params.schema_version`).
    pub target_schema_version: StorageSchemaVersion,
}

/// Request payload for `SettingsCatalogueOperationKind::UpdateSetting`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSettingRequest {
    /// Proposed single-setting mutation target and candidate value.
    pub proposed_update: ProposedSettingUpdate,
    /// Validated pre-apply backup document byte ceiling.
    pub max_backup_bytes: SettingsDocumentByteCeiling,
    /// Presentation and action disclosure flags recorded in `consent_trace`.
    pub consent_flags: ConsentDisclosureFlags,
}

/// Request payload for `SettingsCatalogueOperationKind::ResetSetting`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResetSettingRequest {
    /// Target catalogue setting reset to default.
    pub setting: SettingIdentifier,
    /// Validated secret-free reset value written with `is_user_override: false`.
    pub reset_value: SettingValue,
    /// Validated pre-apply backup document byte ceiling.
    pub max_backup_bytes: SettingsDocumentByteCeiling,
    /// Presentation and action disclosure flags recorded in `consent_trace`.
    pub consent_flags: ConsentDisclosureFlags,
}

/// Request payload for `SettingsCatalogueOperationKind::ExportSettings`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportSettingsRequest {
    /// Validated maximum encoded JSON export byte ceiling.
    pub max_document_bytes: SettingsDocumentByteCeiling,
}

/// Request payload for `SettingsCatalogueOperationKind::ImportSettings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportSettingsRequest {
    /// Validated maximum pre-parse JSON import and pre-apply backup byte ceiling.
    pub max_document_bytes: SettingsDocumentByteCeiling,
    /// Optional expected document kind (`Some(Export)`, `Some(Backup)`, or `None`).
    pub expected_kind: Option<SettingsDocumentKind>,
    /// Untrusted raw UTF-8 bytes or `serde_json::Value` narrowed by `import_document`.
    pub document_payload: ImportSettingsDocumentPayload,
    /// Presentation and action disclosure flags recorded in `consent_trace`.
    pub consent_flags: ConsentDisclosureFlags,
}

/// Request payload for `SettingsCatalogueOperationKind::RestoreBackup`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreBackupRequest {
    /// Target monotonic `SettingsBackupId` to restore exactly.
    pub backup_id: SettingsBackupId,
    /// Validated maximum JSON document byte ceiling for backup decoding and pre-restore safety backup.
    pub max_document_bytes: SettingsDocumentByteCeiling,
    /// Presentation and action disclosure flags recorded in `consent_trace`.
    pub consent_flags: ConsentDisclosureFlags,
}

/// Request payload for `SettingsCatalogueOperationKind::PrepareStoreRootMigrationPlan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareStoreRootMigrationPlanRequest {
    /// Target `ST-02` repointable store-root setting identifier.
    pub setting: SettingIdentifier,
    /// Candidate validated absolute replacement directory path.
    pub target_path: ValidatedStoreRootPath,
    /// Active monotonic lease fencing token guarding migration preparation.
    pub fencing_token: FencingToken,
    /// Non-zero `64`-byte checkpoint identifier digest for `PrepareMigration`.
    pub checkpoint_id_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    /// Non-regressive target storage schema version (`>= params.schema_version`).
    pub target_schema_version: StorageSchemaVersion,
    /// Validated pre-migration settings backup byte ceiling.
    pub max_backup_bytes: SettingsDocumentByteCeiling,
    /// Presentation and action disclosure flags recorded in `consent_trace`.
    pub consent_flags: ConsentDisclosureFlags,
}

/// Request payload for `SettingsCatalogueOperationKind::RecordConsentTrace`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordConsentTraceRequest {
    /// Non-empty bounded (`1..=MAX_CONSENT_TRACE_BATCH_SIZE`) batch of validated `consent_trace` inputs.
    pub entries: Vec<ConsentTraceInput>,
}

/// Request payload for `SettingsCatalogueOperationKind::ReadConsentTrace`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadConsentTraceRequest {
    /// Optional filter matching `ConsentTraceRecord::consent_item`.
    pub consent_item_filter: Option<ConsentItemIdentifier>,
    /// Optional filter matching `ConsentTraceRecord::setting`.
    pub setting_filter: Option<SettingIdentifier>,
    /// Optional filter matching `ConsentTraceRecord::surface`.
    pub surface_filter: Option<SettingsSurfaceIdentifier>,
    /// Bounded page limit (`MIN_CONSENT_TRACE_QUERY_LIMIT..=MAX_CONSENT_TRACE_QUERY_LIMIT`, `1..=256`).
    pub max_records: u16,
}

/// Closed eleven-arm request payload union consumed by [`super::execute_settings_catalogue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsCataloguePayload {
    /// Surface-identical schema introspection (`QuerySchema`).
    QuerySchema(QuerySchemaRequest),
    /// Surface-identical effective settings and diagnostics read (`ReadEffectiveSettings`).
    ReadEffectiveSettings(ReadEffectiveSettingsRequest),
    /// First-run initialization or override-preserving reinstall (`InitializeOrReinstall`).
    InitializeOrReinstall(InitializeOrReinstallRequest),
    /// Admitted backup-before-apply single-setting update (`UpdateSetting`).
    UpdateSetting(UpdateSettingRequest),
    /// Admitted backup-before-apply single-setting reset (`ResetSetting`).
    ResetSetting(ResetSettingRequest),
    /// Secret-free additive-versioned JSON settings export (`ExportSettings`).
    ExportSettings(ExportSettingsRequest),
    /// Validated backup-before-apply JSON settings import (`ImportSettings`).
    ImportSettings(ImportSettingsRequest),
    /// Exact backup restore replacing active settings (`RestoreBackup`).
    RestoreBackup(RestoreBackupRequest),
    /// Reversible lease-fenced `ST-02` store-root migration plan preparation (`PrepareStoreRootMigrationPlan`).
    PrepareStoreRootMigrationPlan(PrepareStoreRootMigrationPlanRequest),
    /// Atomic batch recording of explicit `SI-19`/`SI-20` `consent_trace` rows (`RecordConsentTrace`).
    RecordConsentTrace(RecordConsentTraceRequest),
    /// Paginated chronological `consent_trace` read (`ReadConsentTrace`).
    ReadConsentTrace(ReadConsentTraceRequest),
}

/// Closed eleven-arm outcome union returned by [`super::execute_settings_catalogue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsCatalogueOutcome {
    /// Surface-identical unified catalogue schema view.
    Schema(SettingsSchemaView),
    /// Surface-identical effective settings and diagnostic summary view.
    EffectiveSettings(EffectiveSettingsView),
    /// Initialization or override-preserving reinstall receipt.
    Initialized(InitializeOrReinstallReceipt),
    /// Single-setting mutation receipt.
    Updated(SettingMutationReceipt),
    /// Single-setting reset receipt.
    Reset(SettingMutationReceipt),
    /// Secret-free V1 JSON settings export document.
    Exported(EncodedSettingsDocument),
    /// Validated settings import apply receipt.
    Imported(SettingsSnapshotApplyReceipt),
    /// Exact backup restore apply receipt.
    RestoredBackup(SettingsSnapshotApplyReceipt),
    /// Reversible `ST-02` store-root migration plan descriptor.
    StoreRootMigrationPrepared(Box<StoreRootMigrationPlanDescriptor>),
    /// Atomic `consent_trace` recording batch receipt.
    ConsentTraceRecorded(ConsentTraceBatchReceipt),
    /// Chronological paginated `consent_trace` query view.
    ConsentTrace(ConsentTraceQueryView),
}
