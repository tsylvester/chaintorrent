//! Closed-set `ALL` arrays, canonical spellings, wire codes, boundary admissions, and projections for
//! [`SettingsCatalogueOperationKind`], [`SettingsStorageRecordVersion`], [`SettingsStorageKeyNamespace`],
//! [`SettingsCataloguePayload`], and [`SettingsCatalogueOutcome`] in [`super`].

use ipc_port::declaration::IpcCallerAuthorityTier;
use storage_port::declaration::StorageTableId;

use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsDocumentParseFailureKind,
    SettingsLocalRefusalCause,
};

use super::interface::{
    SettingsCatalogueOperationKind, SettingsCatalogueOperationKindAdmissionReturn,
    SettingsCatalogueOutcome, SettingsCataloguePayload, SettingsStorageKeyNamespace,
    SettingsStorageKeyNamespaceAdmissionReturn, SettingsStorageRecordVersion,
    SettingsStorageRecordVersionAdmissionReturn,
};

fn invalid_identifier_spelling_error() -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            setting: None,
        },
        context: None,
        unconsumed_single_use_input: None,
    })
}

impl SettingsCatalogueOperationKind {
    /// All `11` closed [`SettingsCatalogueOperationKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 11] = [
        Self::QuerySchema,
        Self::ReadEffectiveSettings,
        Self::InitializeOrReinstall,
        Self::UpdateSetting,
        Self::ResetSetting,
        Self::ExportSettings,
        Self::ImportSettings,
        Self::RestoreBackup,
        Self::PrepareStoreRootMigrationPlan,
        Self::RecordConsentTrace,
        Self::ReadConsentTrace,
    ];

    /// Returns the canonical lowercase snake-case spelling for this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::QuerySchema => "query_schema",
            Self::ReadEffectiveSettings => "read_effective_settings",
            Self::InitializeOrReinstall => "initialize_or_reinstall",
            Self::UpdateSetting => "update_setting",
            Self::ResetSetting => "reset_setting",
            Self::ExportSettings => "export_settings",
            Self::ImportSettings => "import_settings",
            Self::RestoreBackup => "restore_backup",
            Self::PrepareStoreRootMigrationPlan => "prepare_store_root_migration_plan",
            Self::RecordConsentTrace => "record_consent_trace",
            Self::ReadConsentTrace => "read_consent_trace",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=11_u8`) for this operation kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::QuerySchema => 1_u8,
            Self::ReadEffectiveSettings => 2_u8,
            Self::InitializeOrReinstall => 3_u8,
            Self::UpdateSetting => 4_u8,
            Self::ResetSetting => 5_u8,
            Self::ExportSettings => 6_u8,
            Self::ImportSettings => 7_u8,
            Self::RestoreBackup => 8_u8,
            Self::PrepareStoreRootMigrationPlan => 9_u8,
            Self::RecordConsentTrace => 10_u8,
            Self::ReadConsentTrace => 11_u8,
        }
    }

    /// Returns `true` for non-mutating read/export operations and `false` for all seven mutating operations.
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        match self {
            Self::QuerySchema
            | Self::ReadEffectiveSettings
            | Self::ExportSettings
            | Self::ReadConsentTrace => true,
            Self::InitializeOrReinstall
            | Self::UpdateSetting
            | Self::ResetSetting
            | Self::ImportSettings
            | Self::RestoreBackup
            | Self::PrepareStoreRootMigrationPlan
            | Self::RecordConsentTrace => false,
        }
    }

    /// Returns the baseline [`IpcCallerAuthorityTier`] required by this operation (individual settings or consent
    /// items may elevate `UpdateSetting`, `ResetSetting`, or `RecordConsentTrace` to `ControlPrincipalWithLocalPresence`).
    #[must_use]
    pub const fn baseline_ipc_authority_tier(self) -> IpcCallerAuthorityTier {
        match self {
            Self::QuerySchema
            | Self::ReadEffectiveSettings
            | Self::UpdateSetting
            | Self::ResetSetting
            | Self::ExportSettings
            | Self::RecordConsentTrace
            | Self::ReadConsentTrace => IpcCallerAuthorityTier::ControlPrincipal,
            Self::InitializeOrReinstall
            | Self::ImportSettings
            | Self::RestoreBackup
            | Self::PrepareStoreRootMigrationPlan => {
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
            }
        }
    }

    /// Admits canonical boundary text into [`SettingsCatalogueOperationKind`].
    pub fn try_from_name(name: &str) -> SettingsCatalogueOperationKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(invalid_identifier_spelling_error())
    }

    /// Admits a nonzero boundary wire code (`1_u8..=11_u8`) into [`SettingsCatalogueOperationKind`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsCatalogueOperationKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(invalid_identifier_spelling_error())
    }
}

impl TryFrom<&str> for SettingsCatalogueOperationKind {
    type Error = SettingsCatalogueError;

    fn try_from(value: &str) -> SettingsCatalogueOperationKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsCatalogueOperationKind {
    type Error = SettingsCatalogueError;

    fn try_from(value: u8) -> SettingsCatalogueOperationKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingsStorageRecordVersion {
    /// All `1` closed [`SettingsStorageRecordVersion`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling for this record version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8`) for this record version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingsStorageRecordVersion`].
    pub fn try_from_name(name: &str) -> SettingsStorageRecordVersionAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(invalid_identifier_spelling_error())
    }

    /// Admits a nonzero boundary wire code (`1_u8`) into [`SettingsStorageRecordVersion`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsStorageRecordVersionAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(invalid_identifier_spelling_error())
    }
}

impl TryFrom<&str> for SettingsStorageRecordVersion {
    type Error = SettingsCatalogueError;

    fn try_from(value: &str) -> SettingsStorageRecordVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsStorageRecordVersion {
    type Error = SettingsCatalogueError;

    fn try_from(value: u8) -> SettingsStorageRecordVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingsStorageKeyNamespace {
    /// All `4` closed [`SettingsStorageKeyNamespace`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::ActiveSettingEntry,
        Self::BackupManifest,
        Self::BackupChunk,
        Self::ConsentTraceEntry,
    ];

    /// Returns the canonical lowercase snake-case spelling for this storage key namespace.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ActiveSettingEntry => "active_setting_entry",
            Self::BackupManifest => "backup_manifest",
            Self::BackupChunk => "backup_chunk",
            Self::ConsentTraceEntry => "consent_trace_entry",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=4_u8`) serving as byte `[0]` of `Bytes64Key`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ActiveSettingEntry => 1_u8,
            Self::BackupManifest => 2_u8,
            Self::BackupChunk => 3_u8,
            Self::ConsentTraceEntry => 4_u8,
        }
    }

    /// Projects this key namespace onto its owning `storage-port` [`StorageTableId`].
    #[must_use]
    pub const fn target_table_id(self) -> StorageTableId {
        match self {
            Self::ActiveSettingEntry | Self::BackupManifest | Self::BackupChunk => {
                StorageTableId::Settings
            }
            Self::ConsentTraceEntry => StorageTableId::ConsentTrace,
        }
    }

    /// Admits canonical boundary text into [`SettingsStorageKeyNamespace`].
    pub fn try_from_name(name: &str) -> SettingsStorageKeyNamespaceAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(invalid_identifier_spelling_error())
    }

    /// Admits a nonzero boundary wire code (`1_u8..=4_u8`) into [`SettingsStorageKeyNamespace`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsStorageKeyNamespaceAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(invalid_identifier_spelling_error())
    }
}

impl TryFrom<&str> for SettingsStorageKeyNamespace {
    type Error = SettingsCatalogueError;

    fn try_from(value: &str) -> SettingsStorageKeyNamespaceAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsStorageKeyNamespace {
    type Error = SettingsCatalogueError;

    fn try_from(value: u8) -> SettingsStorageKeyNamespaceAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingsCataloguePayload {
    /// Projects this closed request payload onto its [`SettingsCatalogueOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> SettingsCatalogueOperationKind {
        match self {
            Self::QuerySchema(_) => SettingsCatalogueOperationKind::QuerySchema,
            Self::ReadEffectiveSettings(_) => SettingsCatalogueOperationKind::ReadEffectiveSettings,
            Self::InitializeOrReinstall(_) => SettingsCatalogueOperationKind::InitializeOrReinstall,
            Self::UpdateSetting(_) => SettingsCatalogueOperationKind::UpdateSetting,
            Self::ResetSetting(_) => SettingsCatalogueOperationKind::ResetSetting,
            Self::ExportSettings(_) => SettingsCatalogueOperationKind::ExportSettings,
            Self::ImportSettings(_) => SettingsCatalogueOperationKind::ImportSettings,
            Self::RestoreBackup(_) => SettingsCatalogueOperationKind::RestoreBackup,
            Self::PrepareStoreRootMigrationPlan(_) => {
                SettingsCatalogueOperationKind::PrepareStoreRootMigrationPlan
            }
            Self::RecordConsentTrace(_) => SettingsCatalogueOperationKind::RecordConsentTrace,
            Self::ReadConsentTrace(_) => SettingsCatalogueOperationKind::ReadConsentTrace,
        }
    }
}

impl SettingsCatalogueOutcome {
    /// Projects this closed operation outcome onto its [`SettingsCatalogueOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> SettingsCatalogueOperationKind {
        match self {
            Self::Schema(_) => SettingsCatalogueOperationKind::QuerySchema,
            Self::EffectiveSettings(_) => SettingsCatalogueOperationKind::ReadEffectiveSettings,
            Self::Initialized(_) => SettingsCatalogueOperationKind::InitializeOrReinstall,
            Self::Updated(_) => SettingsCatalogueOperationKind::UpdateSetting,
            Self::Reset(_) => SettingsCatalogueOperationKind::ResetSetting,
            Self::Exported(_) => SettingsCatalogueOperationKind::ExportSettings,
            Self::Imported(_) => SettingsCatalogueOperationKind::ImportSettings,
            Self::RestoredBackup(_) => SettingsCatalogueOperationKind::RestoreBackup,
            Self::StoreRootMigrationPrepared(_) => {
                SettingsCatalogueOperationKind::PrepareStoreRootMigrationPlan
            }
            Self::ConsentTraceRecorded(_) => SettingsCatalogueOperationKind::RecordConsentTrace,
            Self::ConsentTrace(_) => SettingsCatalogueOperationKind::ReadConsentTrace,
        }
    }
}
