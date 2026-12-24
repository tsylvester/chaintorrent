//! Reusable `test-support` `*Overrides` structs and `build_*` builders for all eleven request payload structs
//! in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
use storage_port::declaration::{STORAGE_BYTES64_WIDTH, StorageSchemaVersion};

use crate::admission::{
    ProposedSettingUpdate, ProposedSettingUpdateOverrides, ProposedSettingsSnapshot,
    ProposedSettingsSnapshotOverrides, SettingValue, ValidatedStoreRootPath,
    ValidatedStoreRootPathConstructorParamsOverrides, build_proposed_setting_update,
    build_proposed_settings_snapshot, build_validated_store_root_path,
};
use crate::declaration::{
    ConsentItemIdentifier, SettingCategoryIdentifier, SettingExposureIdentifier, SettingIdentifier,
    SettingsSurfaceIdentifier,
};
use crate::document_codec::{
    EncodedSettingsDocumentConstructorParamsOverrides, ImportSettingsDocumentPayload,
    SettingsDocumentByteCeiling, SettingsDocumentByteCeilingConstructorParamsOverrides,
    SettingsDocumentKind, build_encoded_settings_document, build_settings_document_byte_ceiling,
};

use super::interface::{
    ConsentDisclosureFlags, ConsentTraceInput, ExportSettingsRequest, ImportSettingsRequest,
    InitializeOrReinstallRequest, PrepareStoreRootMigrationPlanRequest, QuerySchemaRequest,
    ReadConsentTraceRequest, ReadEffectiveSettingsRequest, RecordConsentTraceRequest,
    ResetSettingRequest, RestoreBackupRequest, SettingsBackupId, UpdateSettingRequest,
};
use super::mock::{
    ConsentDisclosureFlagsOverrides, ConsentTraceInputConstructorParamsOverrides,
    SettingsBackupIdConstructorParamsOverrides, build_consent_disclosure_flags,
    build_consent_trace_input, build_settings_backup_id,
};

const DEFAULT_CONSENT_TRACE_QUERY_LIMIT: u16 = 32;
const DEFAULT_MIGRATION_CHECKPOINT_BYTE: u8 = 0x7A;

/// Optional field overrides for [`build_query_schema_request`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuerySchemaRequestOverrides {
    /// Optional replacement category filter.
    pub category_filter: Option<Option<SettingCategoryIdentifier>>,
    /// Optional replacement exposure filter.
    pub exposure_filter: Option<Option<SettingExposureIdentifier>>,
}

/// Builds a valid [`QuerySchemaRequest`] returning all `70` settings when unoverridden.
#[must_use]
pub fn build_query_schema_request(overrides: QuerySchemaRequestOverrides) -> QuerySchemaRequest {
    QuerySchemaRequest {
        category_filter: overrides.category_filter.unwrap_or(None),
        exposure_filter: overrides.exposure_filter.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_read_effective_settings_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadEffectiveSettingsRequestOverrides {
    /// Optional replacement filter settings set.
    pub filter_settings: Option<Option<BTreeSet<SettingIdentifier>>>,
}

/// Builds a valid [`ReadEffectiveSettingsRequest`] with no filter when unoverridden.
#[must_use]
pub fn build_read_effective_settings_request(
    overrides: ReadEffectiveSettingsRequestOverrides,
) -> ReadEffectiveSettingsRequest {
    ReadEffectiveSettingsRequest {
        filter_settings: overrides.filter_settings.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_initialize_or_reinstall_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitializeOrReinstallRequestOverrides {
    /// Optional replacement default values map.
    pub default_values: Option<BTreeMap<SettingIdentifier, SettingValue>>,
    /// Optional replacement onboarding overrides snapshot.
    pub onboarding_overrides: Option<ProposedSettingsSnapshot>,
    /// Optional replacement initial consent-trace inputs.
    pub initial_consents: Option<Vec<ConsentTraceInput>>,
    /// Optional replacement target storage schema version.
    pub target_schema_version: Option<StorageSchemaVersion>,
}

/// Builds a valid [`InitializeOrReinstallRequest`].
#[must_use]
pub fn build_initialize_or_reinstall_request(
    overrides: InitializeOrReinstallRequestOverrides,
) -> InitializeOrReinstallRequest {
    InitializeOrReinstallRequest {
        default_values: overrides.default_values.unwrap_or_else(|| {
            BTreeMap::from([(
                SettingIdentifier::PinLiveProjectArtifacts,
                SettingValue::BooleanToggle(true),
            )])
        }),
        onboarding_overrides: overrides.onboarding_overrides.unwrap_or_else(|| {
            build_proposed_settings_snapshot(ProposedSettingsSnapshotOverrides {
                entries: Some(BTreeMap::new()),
                extra_targets: Some(Vec::new()),
            })
        }),
        initial_consents: overrides.initial_consents.unwrap_or_else(|| {
            vec![build_consent_trace_input(
                ConsentTraceInputConstructorParamsOverrides::default(),
            )]
        }),
        target_schema_version: overrides
            .target_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
    }
}

/// Optional field overrides for [`build_update_setting_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateSettingRequestOverrides {
    /// Optional replacement proposed single-setting update.
    pub proposed_update: Option<ProposedSettingUpdate>,
    /// Optional replacement pre-apply backup ceiling.
    pub max_backup_bytes: Option<SettingsDocumentByteCeiling>,
    /// Optional replacement consent disclosure flags.
    pub consent_flags: Option<ConsentDisclosureFlags>,
}

/// Builds a valid [`UpdateSettingRequest`].
#[must_use]
pub fn build_update_setting_request(
    overrides: UpdateSettingRequestOverrides,
) -> UpdateSettingRequest {
    UpdateSettingRequest {
        proposed_update: overrides.proposed_update.unwrap_or_else(|| {
            build_proposed_setting_update(ProposedSettingUpdateOverrides::default())
        }),
        max_backup_bytes: overrides.max_backup_bytes.unwrap_or_else(|| {
            build_settings_document_byte_ceiling(
                SettingsDocumentByteCeilingConstructorParamsOverrides::default(),
            )
        }),
        consent_flags: overrides.consent_flags.unwrap_or_else(|| {
            build_consent_disclosure_flags(ConsentDisclosureFlagsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_reset_setting_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResetSettingRequestOverrides {
    /// Optional replacement target setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Optional replacement reset setting value.
    pub reset_value: Option<SettingValue>,
    /// Optional replacement pre-apply backup ceiling.
    pub max_backup_bytes: Option<SettingsDocumentByteCeiling>,
    /// Optional replacement consent disclosure flags.
    pub consent_flags: Option<ConsentDisclosureFlags>,
}

/// Builds a valid [`ResetSettingRequest`] defaulting to `UpstreamFallbackAllowed` = `true`.
#[must_use]
pub fn build_reset_setting_request(overrides: ResetSettingRequestOverrides) -> ResetSettingRequest {
    ResetSettingRequest {
        setting: overrides
            .setting
            .unwrap_or(SettingIdentifier::UpstreamFallbackAllowed),
        reset_value: overrides
            .reset_value
            .unwrap_or(SettingValue::BooleanToggle(true)),
        max_backup_bytes: overrides.max_backup_bytes.unwrap_or_else(|| {
            build_settings_document_byte_ceiling(
                SettingsDocumentByteCeilingConstructorParamsOverrides::default(),
            )
        }),
        consent_flags: overrides.consent_flags.unwrap_or_else(|| {
            build_consent_disclosure_flags(ConsentDisclosureFlagsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_export_settings_request`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExportSettingsRequestOverrides {
    /// Optional replacement maximum export document byte ceiling.
    pub max_document_bytes: Option<SettingsDocumentByteCeiling>,
}

/// Builds a valid [`ExportSettingsRequest`].
#[must_use]
pub fn build_export_settings_request(
    overrides: ExportSettingsRequestOverrides,
) -> ExportSettingsRequest {
    ExportSettingsRequest {
        max_document_bytes: overrides.max_document_bytes.unwrap_or_else(|| {
            build_settings_document_byte_ceiling(
                SettingsDocumentByteCeilingConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_import_settings_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportSettingsRequestOverrides {
    /// Optional replacement maximum import/backup document byte ceiling.
    pub max_document_bytes: Option<SettingsDocumentByteCeiling>,
    /// Optional replacement expected document kind filter.
    pub expected_kind: Option<Option<SettingsDocumentKind>>,
    /// Optional replacement untrusted document payload.
    pub document_payload: Option<ImportSettingsDocumentPayload>,
    /// Optional replacement consent disclosure flags.
    pub consent_flags: Option<ConsentDisclosureFlags>,
}

/// Builds a valid [`ImportSettingsRequest`] carrying a secret-free V1 `Export` document payload.
#[must_use]
pub fn build_import_settings_request(
    overrides: ImportSettingsRequestOverrides,
) -> ImportSettingsRequest {
    ImportSettingsRequest {
        max_document_bytes: overrides.max_document_bytes.unwrap_or_else(|| {
            build_settings_document_byte_ceiling(
                SettingsDocumentByteCeilingConstructorParamsOverrides::default(),
            )
        }),
        expected_kind: overrides
            .expected_kind
            .unwrap_or(Some(SettingsDocumentKind::Export)),
        document_payload: overrides.document_payload.unwrap_or_else(|| {
            let encoded = build_encoded_settings_document(
                EncodedSettingsDocumentConstructorParamsOverrides::default(),
            );
            ImportSettingsDocumentPayload::UntrustedBytes(encoded.as_bytes().to_vec())
        }),
        consent_flags: overrides.consent_flags.unwrap_or_else(|| {
            build_consent_disclosure_flags(ConsentDisclosureFlagsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_restore_backup_request`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreBackupRequestOverrides {
    /// Optional replacement target backup identifier.
    pub backup_id: Option<SettingsBackupId>,
    /// Optional replacement maximum document byte ceiling.
    pub max_document_bytes: Option<SettingsDocumentByteCeiling>,
    /// Optional replacement consent disclosure flags.
    pub consent_flags: Option<ConsentDisclosureFlags>,
}

/// Builds a valid [`RestoreBackupRequest`].
#[must_use]
pub fn build_restore_backup_request(
    overrides: RestoreBackupRequestOverrides,
) -> RestoreBackupRequest {
    RestoreBackupRequest {
        backup_id: overrides.backup_id.unwrap_or_else(|| {
            build_settings_backup_id(SettingsBackupIdConstructorParamsOverrides::default())
        }),
        max_document_bytes: overrides.max_document_bytes.unwrap_or_else(|| {
            build_settings_document_byte_ceiling(
                SettingsDocumentByteCeilingConstructorParamsOverrides::default(),
            )
        }),
        consent_flags: overrides.consent_flags.unwrap_or_else(|| {
            build_consent_disclosure_flags(ConsentDisclosureFlagsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_prepare_store_root_migration_plan_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrepareStoreRootMigrationPlanRequestOverrides {
    /// Optional replacement `ST-02` store-root setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Optional replacement validated target store-root path.
    pub target_path: Option<ValidatedStoreRootPath>,
    /// Optional replacement active lease fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement non-zero `64`-byte checkpoint identifier digest.
    pub checkpoint_id_bytes64: Option<[u8; STORAGE_BYTES64_WIDTH]>,
    /// Optional replacement target storage schema version.
    pub target_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement pre-migration backup byte ceiling.
    pub max_backup_bytes: Option<SettingsDocumentByteCeiling>,
    /// Optional replacement consent disclosure flags.
    pub consent_flags: Option<ConsentDisclosureFlags>,
}

/// Builds a valid [`PrepareStoreRootMigrationPlanRequest`] targeting `PlaintextCasRoot`.
#[must_use]
pub fn build_prepare_store_root_migration_plan_request(
    overrides: PrepareStoreRootMigrationPlanRequestOverrides,
) -> PrepareStoreRootMigrationPlanRequest {
    let setting = overrides
        .setting
        .unwrap_or(SettingIdentifier::PlaintextCasRoot);
    let store_root = setting
        .store_root_kind()
        .unwrap_or(StoreRootKind::PlaintextCas);
    PrepareStoreRootMigrationPlanRequest {
        setting,
        target_path: overrides.target_path.unwrap_or_else(|| {
            build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
                store_root: Some(store_root),
                path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                raw_path: Some("/var/lib/chaintorrent/cas_relocated".to_owned()),
            })
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        checkpoint_id_bytes64: overrides
            .checkpoint_id_bytes64
            .unwrap_or([DEFAULT_MIGRATION_CHECKPOINT_BYTE; STORAGE_BYTES64_WIDTH]),
        target_schema_version: overrides
            .target_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
        max_backup_bytes: overrides.max_backup_bytes.unwrap_or_else(|| {
            build_settings_document_byte_ceiling(
                SettingsDocumentByteCeilingConstructorParamsOverrides::default(),
            )
        }),
        consent_flags: overrides.consent_flags.unwrap_or_else(|| {
            build_consent_disclosure_flags(ConsentDisclosureFlagsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_record_consent_trace_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordConsentTraceRequestOverrides {
    /// Optional replacement batch of validated `ConsentTraceInput` entries.
    pub entries: Option<Vec<ConsentTraceInput>>,
}

/// Builds a valid [`RecordConsentTraceRequest`] containing one validated `ConsentTraceInput`.
#[must_use]
pub fn build_record_consent_trace_request(
    overrides: RecordConsentTraceRequestOverrides,
) -> RecordConsentTraceRequest {
    RecordConsentTraceRequest {
        entries: overrides.entries.unwrap_or_else(|| {
            vec![build_consent_trace_input(
                ConsentTraceInputConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_read_consent_trace_request`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadConsentTraceRequestOverrides {
    /// Optional replacement consent item filter.
    pub consent_item_filter: Option<Option<ConsentItemIdentifier>>,
    /// Optional replacement setting filter.
    pub setting_filter: Option<Option<SettingIdentifier>>,
    /// Optional replacement surface filter.
    pub surface_filter: Option<Option<SettingsSurfaceIdentifier>>,
    /// Optional replacement query page limit (`1..=256`).
    pub max_records: Option<u16>,
}

/// Builds a valid [`ReadConsentTraceRequest`] defaulting to `max_records: 32`.
#[must_use]
pub fn build_read_consent_trace_request(
    overrides: ReadConsentTraceRequestOverrides,
) -> ReadConsentTraceRequest {
    ReadConsentTraceRequest {
        consent_item_filter: overrides.consent_item_filter.unwrap_or(None),
        setting_filter: overrides.setting_filter.unwrap_or(None),
        surface_filter: overrides.surface_filter.unwrap_or(None),
        max_records: overrides
            .max_records
            .unwrap_or(DEFAULT_CONSENT_TRACE_QUERY_LIMIT),
    }
}
