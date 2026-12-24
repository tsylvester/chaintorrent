//! Reusable `test-support` `*Overrides` structs and `build_*` builders for operation receipts and consent-trace
//! views in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind, StoreRootRelocationMode};
use storage_port::declaration::{
    StorageCheckpointForm, StorageCheckpointResponseView, StorageCheckpointResponseViewOverrides,
    StorageRootIdentifier, StorageSchemaVersion, build_storage_checkpoint_response_view,
};

use crate::admission::{
    SettingValue, UpdateStoreRootPathParams, ValidatedStoreRootPath,
    ValidatedStoreRootPathConstructorParamsOverrides, ValidatedStoreRootSet,
    ValidatedStoreRootSetConstructorParamsOverrides, build_validated_store_root_path,
    build_validated_store_root_set,
};
use crate::declaration::{SettingApplyModeIdentifier, SettingIdentifier, SettingScopeIdentifier};
use crate::document_codec::{
    SettingsDocumentMetadata, SettingsDocumentMetadataOverrides, build_settings_document_metadata,
};

use super::interface::{
    ConsentTraceBatchReceipt, ConsentTraceEventId, ConsentTraceQueryView, ConsentTraceRecord,
    InitializeOrReinstallReceipt, SettingMutationReceipt, SettingsBackupId,
    SettingsSnapshotApplyReceipt, StoreRootMigrationPlanDescriptor,
};
use super::mock::{
    ConsentTraceEventIdConstructorParamsOverrides, ConsentTraceRecordOverrides,
    SettingsBackupIdConstructorParamsOverrides, build_consent_trace_event_id,
    build_consent_trace_record, build_settings_backup_id,
};

/// Optional field overrides for [`build_initialize_or_reinstall_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitializeOrReinstallReceiptOverrides {
    /// Optional replacement active schema version.
    pub active_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement preserved override settings set.
    pub preserved_override_settings: Option<BTreeSet<SettingIdentifier>>,
    /// Optional replacement initialized default count.
    pub initialized_default_count: Option<usize>,
    /// Optional replacement applied onboarding override count.
    pub applied_onboarding_override_count: Option<usize>,
    /// Optional replacement recorded consent-trace count.
    pub recorded_consent_trace_count: Option<usize>,
    /// Optional replacement effective cache-only mode flag.
    pub effective_cache_only_mode: Option<bool>,
    /// Optional replacement daemon restart flag.
    pub requires_daemon_restart: Option<bool>,
    /// Optional replacement migration job flag.
    pub requires_migration_job: Option<bool>,
}

/// Builds a valid [`InitializeOrReinstallReceipt`].
#[must_use]
pub fn build_initialize_or_reinstall_receipt(
    overrides: InitializeOrReinstallReceiptOverrides,
) -> InitializeOrReinstallReceipt {
    InitializeOrReinstallReceipt {
        active_schema_version: overrides
            .active_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
        preserved_override_settings: overrides.preserved_override_settings.unwrap_or_default(),
        initialized_default_count: overrides.initialized_default_count.unwrap_or(1),
        applied_onboarding_override_count: overrides.applied_onboarding_override_count.unwrap_or(0),
        recorded_consent_trace_count: overrides.recorded_consent_trace_count.unwrap_or(0),
        effective_cache_only_mode: overrides.effective_cache_only_mode.unwrap_or(false),
        requires_daemon_restart: overrides.requires_daemon_restart.unwrap_or(false),
        requires_migration_job: overrides.requires_migration_job.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_setting_mutation_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingMutationReceiptOverrides {
    /// Optional replacement mutated setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Optional replacement setting scope.
    pub scope: Option<SettingScopeIdentifier>,
    /// Optional replacement setting apply mode.
    pub apply_mode: Option<SettingApplyModeIdentifier>,
    /// Optional replacement pre-apply backup id.
    pub pre_apply_backup_id: Option<Option<SettingsBackupId>>,
    /// Optional replacement consent-trace event id.
    pub consent_trace_event_id: Option<ConsentTraceEventId>,
    /// Optional replacement old setting value.
    pub old_value: Option<Option<SettingValue>>,
    /// Optional replacement new setting value.
    pub new_value: Option<SettingValue>,
    /// Optional replacement effective cache-only mode flag.
    pub effective_cache_only_mode: Option<bool>,
    /// Optional replacement daemon restart flag.
    pub requires_daemon_restart: Option<bool>,
    /// Optional replacement migration job flag.
    pub requires_migration_job: Option<bool>,
}

/// Builds a valid [`SettingMutationReceipt`].
#[must_use]
pub fn build_setting_mutation_receipt(
    overrides: SettingMutationReceiptOverrides,
) -> SettingMutationReceipt {
    let setting = overrides
        .setting
        .unwrap_or(SettingIdentifier::UpstreamFallbackAllowed);
    let entry = setting.catalogue_entry();
    SettingMutationReceipt {
        setting,
        scope: overrides.scope.unwrap_or(entry.scope),
        apply_mode: overrides.apply_mode.unwrap_or(entry.apply_mode),
        pre_apply_backup_id: overrides.pre_apply_backup_id.unwrap_or_else(|| {
            Some(build_settings_backup_id(
                SettingsBackupIdConstructorParamsOverrides::default(),
            ))
        }),
        consent_trace_event_id: overrides.consent_trace_event_id.unwrap_or_else(|| {
            build_consent_trace_event_id(ConsentTraceEventIdConstructorParamsOverrides::default())
        }),
        old_value: overrides
            .old_value
            .unwrap_or(Some(SettingValue::BooleanToggle(true))),
        new_value: overrides
            .new_value
            .unwrap_or(SettingValue::BooleanToggle(false)),
        effective_cache_only_mode: overrides.effective_cache_only_mode.unwrap_or(false),
        requires_daemon_restart: overrides
            .requires_daemon_restart
            .unwrap_or_else(|| entry.apply_mode.requires_daemon_restart()),
        requires_migration_job: overrides
            .requires_migration_job
            .unwrap_or_else(|| entry.apply_mode.requires_migration_job()),
    }
}

/// Optional field overrides for [`build_settings_snapshot_apply_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsSnapshotApplyReceiptOverrides {
    /// Optional replacement document metadata.
    pub document_metadata: Option<SettingsDocumentMetadata>,
    /// Optional replacement applied entry count.
    pub applied_entry_count: Option<usize>,
    /// Optional replacement removed override count.
    pub removed_override_count: Option<usize>,
    /// Optional replacement pre-apply backup id.
    pub pre_apply_backup_id: Option<Option<SettingsBackupId>>,
    /// Optional replacement restored backup id.
    pub restored_from_backup_id: Option<Option<SettingsBackupId>>,
    /// Optional replacement consent-trace event id.
    pub consent_trace_event_id: Option<ConsentTraceEventId>,
    /// Optional replacement effective cache-only mode flag.
    pub effective_cache_only_mode: Option<bool>,
    /// Optional replacement daemon restart flag.
    pub requires_daemon_restart: Option<bool>,
    /// Optional replacement migration job flag.
    pub requires_migration_job: Option<bool>,
}

/// Builds a valid [`SettingsSnapshotApplyReceipt`].
#[must_use]
pub fn build_settings_snapshot_apply_receipt(
    overrides: SettingsSnapshotApplyReceiptOverrides,
) -> SettingsSnapshotApplyReceipt {
    SettingsSnapshotApplyReceipt {
        document_metadata: overrides.document_metadata.unwrap_or_else(|| {
            build_settings_document_metadata(SettingsDocumentMetadataOverrides::default())
        }),
        applied_entry_count: overrides.applied_entry_count.unwrap_or(1),
        removed_override_count: overrides.removed_override_count.unwrap_or(0),
        pre_apply_backup_id: overrides.pre_apply_backup_id.unwrap_or_else(|| {
            Some(build_settings_backup_id(
                SettingsBackupIdConstructorParamsOverrides::default(),
            ))
        }),
        restored_from_backup_id: overrides.restored_from_backup_id.unwrap_or(None),
        consent_trace_event_id: overrides.consent_trace_event_id.unwrap_or_else(|| {
            build_consent_trace_event_id(ConsentTraceEventIdConstructorParamsOverrides::default())
        }),
        effective_cache_only_mode: overrides.effective_cache_only_mode.unwrap_or(false),
        requires_daemon_restart: overrides.requires_daemon_restart.unwrap_or(false),
        requires_migration_job: overrides.requires_migration_job.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_store_root_migration_plan_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreRootMigrationPlanDescriptorOverrides {
    /// Optional replacement store-root setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Optional replacement `StoreRootKind`.
    pub store_root_kind: Option<StoreRootKind>,
    /// Optional replacement `StorageRootIdentifier`.
    pub storage_root: Option<StorageRootIdentifier>,
    /// Optional replacement `StoreRootRelocationMode`.
    pub relocation_mode: Option<StoreRootRelocationMode>,
    /// Optional replacement source store-root path.
    pub source_path: Option<ValidatedStoreRootPath>,
    /// Optional replacement target store-root path.
    pub target_path: Option<ValidatedStoreRootPath>,
    /// Optional replacement effective store-root set.
    pub effective_store_roots: Option<ValidatedStoreRootSet>,
    /// Optional replacement lease fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement source storage schema version.
    pub source_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement target storage schema version.
    pub target_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement prepared checkpoint form.
    pub prepared_checkpoint_form: Option<StorageCheckpointForm>,
    /// Optional replacement commit checkpoint form.
    pub commit_checkpoint_form: Option<StorageCheckpointForm>,
    /// Optional replacement rollback checkpoint form.
    pub rollback_checkpoint_form: Option<StorageCheckpointForm>,
    /// Optional replacement checkpoint response receipt view.
    pub checkpoint_receipt: Option<StorageCheckpointResponseView>,
    /// Optional replacement pre-migration backup id.
    pub pre_migration_backup_id: Option<Option<SettingsBackupId>>,
    /// Optional replacement consent-trace event id.
    pub consent_trace_event_id: Option<ConsentTraceEventId>,
    /// Optional replacement daemon restart flag.
    pub requires_daemon_restart: Option<bool>,
}

/// Builds a valid [`StoreRootMigrationPlanDescriptor`] defaulting to `PlaintextCasRoot`.
#[must_use]
pub fn build_store_root_migration_plan_descriptor(
    overrides: StoreRootMigrationPlanDescriptorOverrides,
) -> StoreRootMigrationPlanDescriptor {
    let store_root_kind = overrides
        .store_root_kind
        .unwrap_or(StoreRootKind::PlaintextCas);
    let setting = overrides
        .setting
        .unwrap_or_else(|| SettingIdentifier::for_store_root_kind(store_root_kind));
    let storage_root = overrides
        .storage_root
        .unwrap_or(StorageRootIdentifier::PlaintextCas);
    let relocation_mode = overrides
        .relocation_mode
        .unwrap_or_else(|| store_root_kind.relocation_mode());
    let base_roots =
        build_validated_store_root_set(ValidatedStoreRootSetConstructorParamsOverrides::default());
    let source_path = overrides
        .source_path
        .unwrap_or_else(|| base_roots.get(store_root_kind).clone());
    let target_path = overrides.target_path.unwrap_or_else(|| {
        build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
            store_root: Some(store_root_kind),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            raw_path: Some("/var/lib/chaintorrent/cas_relocated".to_owned()),
        })
    });
    let effective_store_roots = overrides.effective_store_roots.unwrap_or_else(|| {
        base_roots
            .with_updated_root(UpdateStoreRootPathParams {
                root: store_root_kind,
                new_path: target_path.clone(),
            })
            .expect("relocated path is distinct from the other five store roots")
    });
    let source_schema_version = overrides
        .source_schema_version
        .unwrap_or(StorageSchemaVersion::V1);
    let target_schema_version = overrides
        .target_schema_version
        .unwrap_or(StorageSchemaVersion::V1);
    StoreRootMigrationPlanDescriptor {
        setting,
        store_root_kind,
        storage_root,
        relocation_mode,
        source_path,
        target_path,
        effective_store_roots,
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        source_schema_version,
        target_schema_version,
        prepared_checkpoint_form: overrides.prepared_checkpoint_form.unwrap_or(
            StorageCheckpointForm::PrepareMigration {
                store_root: storage_root,
                source_version: source_schema_version,
                target_version: target_schema_version,
            },
        ),
        commit_checkpoint_form: overrides.commit_checkpoint_form.unwrap_or(
            StorageCheckpointForm::CommitMigration {
                store_root: storage_root,
                source_version: source_schema_version,
                target_version: target_schema_version,
            },
        ),
        rollback_checkpoint_form: overrides.rollback_checkpoint_form.unwrap_or(
            StorageCheckpointForm::RollbackCheckpoint {
                store_root: storage_root,
                target_version: source_schema_version,
            },
        ),
        checkpoint_receipt:
            overrides.checkpoint_receipt.unwrap_or_else(|| {
                build_storage_checkpoint_response_view(
                    StorageCheckpointResponseViewOverrides::default(),
                )
            }),
        pre_migration_backup_id: overrides.pre_migration_backup_id.unwrap_or_else(|| {
            Some(build_settings_backup_id(
                SettingsBackupIdConstructorParamsOverrides::default(),
            ))
        }),
        consent_trace_event_id: overrides.consent_trace_event_id.unwrap_or_else(|| {
            build_consent_trace_event_id(ConsentTraceEventIdConstructorParamsOverrides::default())
        }),
        requires_daemon_restart: overrides.requires_daemon_restart.unwrap_or(matches!(
            relocation_mode,
            StoreRootRelocationMode::RepointableMigrationWithRestart
        )),
    }
}

/// Optional field overrides for [`build_consent_trace_batch_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsentTraceBatchReceiptOverrides {
    /// Optional replacement recorded events vector.
    pub recorded_events: Option<Vec<ConsentTraceRecord>>,
}

/// Builds a valid [`ConsentTraceBatchReceipt`] containing one default `ConsentTraceRecord`.
#[must_use]
pub fn build_consent_trace_batch_receipt(
    overrides: ConsentTraceBatchReceiptOverrides,
) -> ConsentTraceBatchReceipt {
    ConsentTraceBatchReceipt {
        recorded_events: overrides.recorded_events.unwrap_or_else(|| {
            vec![build_consent_trace_record(
                ConsentTraceRecordOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_consent_trace_query_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsentTraceQueryViewOverrides {
    /// Optional replacement queried events vector.
    pub events: Option<Vec<ConsentTraceRecord>>,
    /// Optional replacement truncation indicator.
    pub truncated: Option<bool>,
}

/// Builds a valid [`ConsentTraceQueryView`] defaulting to one event and `truncated: false`.
#[must_use]
pub fn build_consent_trace_query_view(
    overrides: ConsentTraceQueryViewOverrides,
) -> ConsentTraceQueryView {
    ConsentTraceQueryView {
        events: overrides.events.unwrap_or_else(|| {
            vec![build_consent_trace_record(
                ConsentTraceRecordOverrides::default(),
            )]
        }),
        truncated: overrides.truncated.unwrap_or(false),
    }
}
