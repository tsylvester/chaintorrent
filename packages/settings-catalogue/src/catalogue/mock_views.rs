//! Reusable `test-support` `*Overrides` structs and `build_*` builders for persisted record views and
//! schema/diagnostic views in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use ipc_port::declaration::IpcCallerAuthorityTier;
use platform_paths_port::declaration::{StoreRootKind, StoreRootRelocationMode};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_principal_id,
};
use storage_port::declaration::StorageSchemaVersion;

use crate::admission::SettingValue;
use crate::declaration::{
    BandwidthLimitDescriptor, ConsentItemIdentifier, IdleCpuLimitDescriptor,
    SETTINGS_CATALOGUE_COUNT, SettingApplyModeIdentifier, SettingCatalogueEntry,
    SettingDefaultValue, SettingIdentifier, SettingScopeIdentifier, SettingsDocumentVersion,
    SettingsSurfaceIdentifier, build_default_settings_catalogue_snapshot, catalogue_entries,
};
use crate::document_codec::{
    SettingsDocumentTimestamp, SettingsDocumentTimestampConstructorParamsOverrides,
    build_settings_document_timestamp,
};

use super::interface::{
    EffectiveSettingsView, SettingsDiagnosticSummary, SettingsSchemaItemView, SettingsSchemaView,
    SettingsStorageRecordVersion, StoredSettingRecord,
};

/// Optional field overrides for [`build_stored_setting_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredSettingRecordOverrides {
    /// Optional replacement setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Optional replacement setting scope.
    pub scope: Option<SettingScopeIdentifier>,
    /// Optional replacement apply mode.
    pub apply_mode: Option<SettingApplyModeIdentifier>,
    /// Optional replacement storage schema version.
    pub schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement record payload version.
    pub record_version: Option<SettingsStorageRecordVersion>,
    /// Optional replacement user-override flag.
    pub is_user_override: Option<bool>,
    /// Optional replacement catalogue default value.
    pub default_value: Option<SettingDefaultValue>,
    /// Optional replacement persisted effective value.
    pub effective_value: Option<Option<SettingValue>>,
    /// Optional replacement last changed surface.
    pub last_changed_surface: Option<SettingsSurfaceIdentifier>,
    /// Optional replacement last changed principal.
    pub last_changed_principal: Option<Option<PrincipalId>>,
    /// Optional replacement update timestamp.
    pub updated_at_unix_millis: Option<SettingsDocumentTimestamp>,
}

/// Builds a valid [`StoredSettingRecord`] defaulting to `UpstreamFallbackAllowed` (`true`).
#[must_use]
pub fn build_stored_setting_record(overrides: StoredSettingRecordOverrides) -> StoredSettingRecord {
    let setting = overrides
        .setting
        .unwrap_or(SettingIdentifier::UpstreamFallbackAllowed);
    let entry = setting.catalogue_entry();
    StoredSettingRecord {
        setting,
        scope: overrides.scope.unwrap_or(entry.scope),
        apply_mode: overrides.apply_mode.unwrap_or(entry.apply_mode),
        schema_version: overrides.schema_version.unwrap_or(StorageSchemaVersion::V1),
        record_version: overrides
            .record_version
            .unwrap_or(SettingsStorageRecordVersion::V1),
        is_user_override: overrides.is_user_override.unwrap_or(true),
        default_value: overrides
            .default_value
            .unwrap_or_else(|| setting.default_value()),
        effective_value: overrides
            .effective_value
            .unwrap_or(Some(SettingValue::BooleanToggle(true))),
        last_changed_surface: overrides
            .last_changed_surface
            .unwrap_or(SettingsSurfaceIdentifier::Cli),
        last_changed_principal: overrides.last_changed_principal.unwrap_or_else(|| {
            Some(build_principal_id(
                PrincipalIdConstructorParamsOverrides::default(),
            ))
        }),
        updated_at_unix_millis: overrides.updated_at_unix_millis.unwrap_or_else(|| {
            build_settings_document_timestamp(
                SettingsDocumentTimestampConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_settings_schema_item_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsSchemaItemViewOverrides {
    /// Optional replacement catalogue entry.
    pub entry: Option<SettingCatalogueEntry>,
    /// Optional replacement required IPC authority tier.
    pub required_ipc_authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional replacement catalogue default value.
    pub default_value: Option<SettingDefaultValue>,
    /// Optional replacement MVP editability flag.
    pub is_editable_in_mvp: Option<bool>,
    /// Optional replacement install-time visibility flag.
    pub shown_at_install: Option<bool>,
    /// Optional replacement daemon restart flag.
    pub requires_daemon_restart: Option<bool>,
    /// Optional replacement migration job flag.
    pub requires_migration_job: Option<bool>,
    /// Optional replacement store-root relocation mode.
    pub store_root_relocation_mode: Option<Option<StoreRootRelocationMode>>,
}

/// Builds a valid [`SettingsSchemaItemView`] defaulting to `ConfigDirectoryRoot`.
#[must_use]
pub fn build_settings_schema_item_view(
    overrides: SettingsSchemaItemViewOverrides,
) -> SettingsSchemaItemView {
    let entry = overrides
        .entry
        .unwrap_or_else(|| SettingIdentifier::ConfigDirectoryRoot.catalogue_entry());
    SettingsSchemaItemView {
        entry,
        required_ipc_authority_tier: overrides
            .required_ipc_authority_tier
            .unwrap_or_else(|| entry.required_ipc_authority_tier()),
        default_value: overrides
            .default_value
            .unwrap_or_else(|| entry.identifier.default_value()),
        is_editable_in_mvp: overrides
            .is_editable_in_mvp
            .unwrap_or_else(|| entry.exposure.is_editable_in_mvp()),
        shown_at_install: overrides
            .shown_at_install
            .unwrap_or_else(|| entry.exposure.shown_at_install()),
        requires_daemon_restart: overrides
            .requires_daemon_restart
            .unwrap_or_else(|| entry.apply_mode.requires_daemon_restart()),
        requires_migration_job: overrides
            .requires_migration_job
            .unwrap_or_else(|| entry.apply_mode.requires_migration_job()),
        store_root_relocation_mode: overrides
            .store_root_relocation_mode
            .unwrap_or_else(|| entry.linked_store_root.map(StoreRootKind::relocation_mode)),
    }
}

/// Optional field overrides for [`build_settings_schema_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsSchemaViewOverrides {
    /// Optional replacement settings document version.
    pub document_version: Option<SettingsDocumentVersion>,
    /// Optional replacement storage schema version.
    pub storage_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement declared setting count.
    pub total_declared_settings: Option<usize>,
    /// Optional replacement consent item set.
    pub consent_items: Option<BTreeSet<ConsentItemIdentifier>>,
    /// Optional replacement store-root setting set.
    pub store_root_settings: Option<BTreeSet<SettingIdentifier>>,
    /// Optional replacement schema items vector.
    pub items: Option<Vec<SettingsSchemaItemView>>,
}

/// Builds a valid [`SettingsSchemaView`] containing all `70` declared settings when unoverridden.
#[must_use]
pub fn build_settings_schema_view(overrides: SettingsSchemaViewOverrides) -> SettingsSchemaView {
    SettingsSchemaView {
        document_version: overrides
            .document_version
            .unwrap_or(SettingsDocumentVersion::V1),
        storage_schema_version: overrides
            .storage_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
        total_declared_settings: overrides
            .total_declared_settings
            .unwrap_or(SETTINGS_CATALOGUE_COUNT),
        consent_items: overrides
            .consent_items
            .unwrap_or_else(|| ConsentItemIdentifier::ALL.into_iter().collect()),
        store_root_settings: overrides.store_root_settings.unwrap_or_else(|| {
            StoreRootKind::ALL
                .into_iter()
                .map(SettingIdentifier::for_store_root_kind)
                .collect()
        }),
        items: overrides.items.unwrap_or_else(|| {
            catalogue_entries()
                .iter()
                .copied()
                .map(|entry| {
                    build_settings_schema_item_view(SettingsSchemaItemViewOverrides {
                        entry: Some(entry),
                        ..Default::default()
                    })
                })
                .collect()
        }),
    }
}

/// Optional field overrides for [`build_settings_diagnostic_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDiagnosticSummaryOverrides {
    /// Optional replacement active schema version.
    pub active_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement declared setting count.
    pub declared_setting_count: Option<usize>,
    /// Optional replacement stored record count.
    pub stored_record_count: Option<usize>,
    /// Optional replacement user override count.
    pub user_override_count: Option<usize>,
    /// Optional replacement cache-only mode flag.
    pub cache_only_mode: Option<bool>,
    /// Optional replacement upload bandwidth limit descriptor.
    pub upload_bandwidth_limit: Option<BandwidthLimitDescriptor>,
    /// Optional replacement idle-CPU limit descriptor.
    pub idle_cpu_limit: Option<IdleCpuLimitDescriptor>,
    /// Optional replacement configured store-root count.
    pub configured_store_root_count: Option<usize>,
    /// Optional replacement pending restart flag.
    pub pending_restart_required: Option<bool>,
}

/// Builds a valid [`SettingsDiagnosticSummary`] with default unlimited `RO-07` descriptors.
#[must_use]
pub fn build_settings_diagnostic_summary(
    overrides: SettingsDiagnosticSummaryOverrides,
) -> SettingsDiagnosticSummary {
    SettingsDiagnosticSummary {
        active_schema_version: overrides
            .active_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
        declared_setting_count: overrides
            .declared_setting_count
            .unwrap_or(SETTINGS_CATALOGUE_COUNT),
        stored_record_count: overrides.stored_record_count.unwrap_or(1),
        user_override_count: overrides.user_override_count.unwrap_or(1),
        cache_only_mode: overrides.cache_only_mode.unwrap_or(false),
        upload_bandwidth_limit: overrides
            .upload_bandwidth_limit
            .unwrap_or(BandwidthLimitDescriptor::Unlimited),
        idle_cpu_limit: overrides
            .idle_cpu_limit
            .unwrap_or(IdleCpuLimitDescriptor::Unlimited),
        configured_store_root_count: overrides.configured_store_root_count.unwrap_or(0),
        pending_restart_required: overrides.pending_restart_required.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_effective_settings_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EffectiveSettingsViewOverrides {
    /// Optional replacement persisted setting entries map.
    pub entries: Option<BTreeMap<SettingIdentifier, StoredSettingRecord>>,
    /// Optional replacement defaults map.
    pub defaults: Option<BTreeMap<SettingIdentifier, SettingDefaultValue>>,
    /// Optional replacement diagnostic summary.
    pub diagnostics: Option<SettingsDiagnosticSummary>,
}

/// Builds a valid [`EffectiveSettingsView`].
#[must_use]
pub fn build_effective_settings_view(
    overrides: EffectiveSettingsViewOverrides,
) -> EffectiveSettingsView {
    EffectiveSettingsView {
        entries: overrides.entries.unwrap_or_else(|| {
            let record = build_stored_setting_record(StoredSettingRecordOverrides::default());
            BTreeMap::from([(record.setting, record)])
        }),
        defaults: overrides
            .defaults
            .unwrap_or_else(build_default_settings_catalogue_snapshot),
        diagnostics: overrides.diagnostics.unwrap_or_else(|| {
            build_settings_diagnostic_summary(SettingsDiagnosticSummaryOverrides::default())
        }),
    }
}
