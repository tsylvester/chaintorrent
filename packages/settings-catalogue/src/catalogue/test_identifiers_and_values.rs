//! Unit tests for closed-set catalogue identifiers, payload/outcome projections, and `mock_execute_settings_catalogue` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use ipc_port::declaration::IpcCallerAuthorityTier;
use storage_port::declaration::StorageTableId;

use crate::document_codec::{
    SettingsDocumentTimestampConstructorParamsOverrides, build_settings_document_timestamp,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsDocumentParseFailureKind,
    SettingsLocalRefusalCause,
};

use super::test::{assert_send_sync_static, poll_ready};
use super::{
    ConsentDisclosureFlags, ConsentTraceEventId, ConsentTraceEventIdConstructorParams,
    ExecuteSettingsCatalogueFn, ExportSettingsRequestOverrides, ImportSettingsRequestOverrides,
    InitializeOrReinstallRequestOverrides, PrepareStoreRootMigrationPlanRequestOverrides,
    QuerySchemaRequestOverrides, ReadConsentTraceRequestOverrides,
    ReadEffectiveSettingsRequestOverrides, RecordConsentTraceRequestOverrides,
    ResetSettingRequestOverrides, RestoreBackupRequestOverrides, SettingsBackupId,
    SettingsBackupIdConstructorParams, SettingsCatalogueOperationKind, SettingsCatalogueOutcome,
    SettingsCatalogueParams, SettingsCataloguePayload, SettingsStorageKeyNamespace,
    SettingsStorageRecordVersion, UpdateSettingRequestOverrides, build_consent_trace_batch_receipt,
    build_consent_trace_query_view, build_effective_settings_view, build_export_settings_request,
    build_import_settings_request, build_initialize_or_reinstall_receipt,
    build_initialize_or_reinstall_request, build_prepare_store_root_migration_plan_request,
    build_query_schema_request, build_read_consent_trace_request,
    build_read_effective_settings_request, build_record_consent_trace_request,
    build_reset_setting_request, build_restore_backup_request, build_setting_mutation_receipt,
    build_settings_catalogue_deps, build_settings_catalogue_params,
    build_settings_diagnostic_summary, build_settings_schema_view,
    build_settings_snapshot_apply_receipt, build_store_root_migration_plan_descriptor,
    build_update_setting_request, execute_settings_catalogue, mock_execute_settings_catalogue,
};

// Covers: ST-01, ST-05, IC-04, BRANCH-CLOSED-SET-ORDER
// Contract: ALL arrays across SettingsCatalogueOperationKind, SettingsStorageRecordVersion, and SettingsStorageKeyNamespace are strictly ascending in derived Ord and nonzero wire_code order matching BTreeSet iteration, and value objects order deterministically.
// Arrange: ALL slices and distinct SettingsBackupId, ConsentTraceEventId, ConsentDisclosureFlags, and SettingsDiagnosticSummary instances.
// Act: verify adjacent strict ordering, BTreeSet round-trips, wire codes 1..=N, and value-object Ord comparisons.
// Assert: every ALL slice matches its BTreeSet iteration and 1..=N wire codes, and value objects satisfy strict total order.
#[test]
fn closed_set_identifiers_and_value_objects_obey_strict_ascending_order() {
    // Arrange
    assert_send_sync_static::<SettingsCatalogueParams>();
    assert_send_sync_static::<SettingsCataloguePayload>();
    assert_send_sync_static::<SettingsCatalogueOutcome>();
    let _fn_ptr: ExecuteSettingsCatalogueFn = execute_settings_catalogue;
    let _mock_ptr: ExecuteSettingsCatalogueFn = mock_execute_settings_catalogue;
    let ops = SettingsCatalogueOperationKind::ALL;
    let vers = SettingsStorageRecordVersion::ALL;
    let ns = SettingsStorageKeyNamespace::ALL;
    let ts = build_settings_document_timestamp(
        SettingsDocumentTimestampConstructorParamsOverrides::default(),
    );
    let d1 = build_settings_diagnostic_summary(Default::default());
    let mut d2 = d1;
    d2.stored_record_count += 1;

    // Act
    let ops_set: BTreeSet<_> = ops.into_iter().collect();
    let ns_set: BTreeSet<_> = ns.into_iter().collect();
    let b1 = SettingsBackupId::try_new(SettingsBackupIdConstructorParams { id: 1 }).expect("id 1");
    let b2 = SettingsBackupId::try_new(SettingsBackupIdConstructorParams { id: 2 }).expect("id 2");
    let e1 = ConsentTraceEventId::try_new(ConsentTraceEventIdConstructorParams {
        recorded_at_unix_millis: ts,
        sequence: 1,
    })
    .expect("seq 1");
    let e2 = ConsentTraceEventId::try_new(ConsentTraceEventIdConstructorParams {
        recorded_at_unix_millis: ts,
        sequence: 2,
    })
    .expect("seq 2");

    // Assert
    assert_eq!(ops_set.into_iter().collect::<Vec<_>>(), ops.to_vec());
    for (idx, op) in ops.iter().enumerate() {
        assert_eq!(usize::from(op.wire_code()), idx + 1);
    }
    assert_eq!(vers, [SettingsStorageRecordVersion::V1]);
    assert_eq!(vers[0].wire_code(), 1);
    assert_eq!(ns_set.into_iter().collect::<Vec<_>>(), ns.to_vec());
    for (idx, item) in ns.iter().enumerate() {
        assert_eq!(usize::from(item.wire_code()), idx + 1);
    }
    assert!(b1 < b2);
    assert!(e1 < e2);
    assert!(
        ConsentDisclosureFlags {
            shown: false,
            acted: false,
        } < ConsentDisclosureFlags {
            shown: true,
            acted: false,
        }
    );
    assert!(d1 < d2);
} // closed_set_identifiers_and_value_objects_obey_strict_ascending_order

// Covers: ST-01, ST-03@v2, ST-05, IC-04, BRANCH-CATALOGUE-IDENTIFIER-SPELLING-WIRE-CODE-AND-PROJECTIONS, BRANCH-CATALOGUE-IDENTIFIER-ADMISSION-VALID, BRANCH-CATALOGUE-IDENTIFIER-ADMISSION-UNKNOWN
// Contract: all three closed catalogue identifiers round-trip canonical names and nonzero wire codes, project read-only, baseline IPC authority, target table, and payload/outcome operation_kind accurately, and refuse invalid spellings or wire codes.
// Arrange: every variant of SettingsCatalogueOperationKind, SettingsStorageRecordVersion, SettingsStorageKeyNamespace, SettingsCataloguePayload, and SettingsCatalogueOutcome plus invalid names/wire codes.
// Act: invoke name(), wire_code(), try_from_name(), TryFrom<&str>, try_from_wire_code(), TryFrom<u8>, projections, and operation_kind().
// Assert: all valid variants round-trip and match declared projections; invalid inputs fail with whole InvalidIdentifierSpelling SettingsCatalogueError.
#[test]
fn catalogue_identifiers_project_and_admit_closed_sets_fail_closed() {
    // Arrange
    let expected_err = || {
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                setting: None,
            },
            context: None,
            unconsumed_single_use_input: None,
        })
    };
    let deps = build_settings_catalogue_deps(Default::default());
    let params = build_settings_catalogue_params(Default::default());

    // Act & Assert
    for op in SettingsCatalogueOperationKind::ALL {
        assert_eq!(
            SettingsCatalogueOperationKind::try_from_name(op.name()).expect("name"),
            op
        );
        assert_eq!(
            SettingsCatalogueOperationKind::try_from(op.name()).expect("str"),
            op
        );
        assert_eq!(
            SettingsCatalogueOperationKind::try_from_wire_code(op.wire_code()).expect("code"),
            op
        );
        assert_eq!(
            SettingsCatalogueOperationKind::try_from(op.wire_code()).expect("u8"),
            op
        );
        let read_only = matches!(
            op,
            SettingsCatalogueOperationKind::QuerySchema
                | SettingsCatalogueOperationKind::ReadEffectiveSettings
                | SettingsCatalogueOperationKind::ExportSettings
                | SettingsCatalogueOperationKind::ReadConsentTrace
        );
        assert_eq!(op.is_read_only(), read_only);
        let expected_tier = match op {
            SettingsCatalogueOperationKind::InitializeOrReinstall
            | SettingsCatalogueOperationKind::ImportSettings
            | SettingsCatalogueOperationKind::RestoreBackup
            | SettingsCatalogueOperationKind::PrepareStoreRootMigrationPlan => {
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
            }
            SettingsCatalogueOperationKind::QuerySchema
            | SettingsCatalogueOperationKind::ReadEffectiveSettings
            | SettingsCatalogueOperationKind::UpdateSetting
            | SettingsCatalogueOperationKind::ResetSetting
            | SettingsCatalogueOperationKind::ExportSettings
            | SettingsCatalogueOperationKind::RecordConsentTrace
            | SettingsCatalogueOperationKind::ReadConsentTrace => {
                IpcCallerAuthorityTier::ControlPrincipal
            }
        };
        assert_eq!(op.baseline_ipc_authority_tier(), expected_tier);
    }
    assert_eq!(
        SettingsCatalogueOperationKind::try_from_name("QUERY_SCHEMA")
            .expect_err("uppercase rejected"),
        expected_err()
    );
    assert_eq!(
        SettingsCatalogueOperationKind::try_from_wire_code(0).expect_err("0 rejected"),
        expected_err()
    );
    assert_eq!(
        SettingsCatalogueOperationKind::try_from_wire_code(12).expect_err("12 rejected"),
        expected_err()
    );

    assert_eq!(
        SettingsStorageRecordVersion::try_from_name("v1").expect("v1"),
        SettingsStorageRecordVersion::V1
    );
    assert_eq!(
        SettingsStorageRecordVersion::try_from("v1").expect("v1 str"),
        SettingsStorageRecordVersion::V1
    );
    assert_eq!(
        SettingsStorageRecordVersion::try_from_wire_code(1).expect("1"),
        SettingsStorageRecordVersion::V1
    );
    assert_eq!(
        SettingsStorageRecordVersion::try_from(1_u8).expect("1 u8"),
        SettingsStorageRecordVersion::V1
    );
    assert_eq!(
        SettingsStorageRecordVersion::try_from_name("v2").expect_err("v2 rejected"),
        expected_err()
    );
    assert_eq!(
        SettingsStorageRecordVersion::try_from_wire_code(0).expect_err("0 rejected"),
        expected_err()
    );

    for ns in SettingsStorageKeyNamespace::ALL {
        assert_eq!(
            SettingsStorageKeyNamespace::try_from_name(ns.name()).expect("name"),
            ns
        );
        assert_eq!(
            SettingsStorageKeyNamespace::try_from(ns.name()).expect("str"),
            ns
        );
        assert_eq!(
            SettingsStorageKeyNamespace::try_from_wire_code(ns.wire_code()).expect("code"),
            ns
        );
        assert_eq!(
            SettingsStorageKeyNamespace::try_from(ns.wire_code()).expect("u8"),
            ns
        );
        let expected_table = match ns {
            SettingsStorageKeyNamespace::ActiveSettingEntry
            | SettingsStorageKeyNamespace::BackupManifest
            | SettingsStorageKeyNamespace::BackupChunk => StorageTableId::Settings,
            SettingsStorageKeyNamespace::ConsentTraceEntry => StorageTableId::ConsentTrace,
        };
        assert_eq!(ns.target_table_id(), expected_table);
    }
    assert_eq!(
        SettingsStorageKeyNamespace::try_from_name("").expect_err("empty rejected"),
        expected_err()
    );
    assert_eq!(
        SettingsStorageKeyNamespace::try_from_wire_code(5).expect_err("5 rejected"),
        expected_err()
    );

    let payload_pairs = [
        (
            SettingsCataloguePayload::QuerySchema(build_query_schema_request(
                QuerySchemaRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::QuerySchema,
        ),
        (
            SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
                ReadEffectiveSettingsRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::ReadEffectiveSettings,
        ),
        (
            SettingsCataloguePayload::InitializeOrReinstall(build_initialize_or_reinstall_request(
                InitializeOrReinstallRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::InitializeOrReinstall,
        ),
        (
            SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
                UpdateSettingRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::UpdateSetting,
        ),
        (
            SettingsCataloguePayload::ResetSetting(build_reset_setting_request(
                ResetSettingRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::ResetSetting,
        ),
        (
            SettingsCataloguePayload::ExportSettings(build_export_settings_request(
                ExportSettingsRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::ExportSettings,
        ),
        (
            SettingsCataloguePayload::ImportSettings(build_import_settings_request(
                ImportSettingsRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::ImportSettings,
        ),
        (
            SettingsCataloguePayload::RestoreBackup(build_restore_backup_request(
                RestoreBackupRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::RestoreBackup,
        ),
        (
            SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
                build_prepare_store_root_migration_plan_request(
                    PrepareStoreRootMigrationPlanRequestOverrides::default(),
                ),
            ),
            SettingsCatalogueOperationKind::PrepareStoreRootMigrationPlan,
        ),
        (
            SettingsCataloguePayload::RecordConsentTrace(build_record_consent_trace_request(
                RecordConsentTraceRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::RecordConsentTrace,
        ),
        (
            SettingsCataloguePayload::ReadConsentTrace(build_read_consent_trace_request(
                ReadConsentTraceRequestOverrides::default(),
            )),
            SettingsCatalogueOperationKind::ReadConsentTrace,
        ),
    ];
    for (payload, expected_op) in payload_pairs {
        assert_eq!(payload.operation_kind(), expected_op);
    }

    let outcome_pairs = [
        (
            SettingsCatalogueOutcome::Schema(build_settings_schema_view(Default::default())),
            SettingsCatalogueOperationKind::QuerySchema,
        ),
        (
            SettingsCatalogueOutcome::EffectiveSettings(build_effective_settings_view(
                Default::default(),
            )),
            SettingsCatalogueOperationKind::ReadEffectiveSettings,
        ),
        (
            SettingsCatalogueOutcome::Initialized(build_initialize_or_reinstall_receipt(
                Default::default(),
            )),
            SettingsCatalogueOperationKind::InitializeOrReinstall,
        ),
        (
            SettingsCatalogueOutcome::Updated(build_setting_mutation_receipt(Default::default())),
            SettingsCatalogueOperationKind::UpdateSetting,
        ),
        (
            SettingsCatalogueOutcome::Reset(build_setting_mutation_receipt(Default::default())),
            SettingsCatalogueOperationKind::ResetSetting,
        ),
        (
            SettingsCatalogueOutcome::Exported(
                crate::document_codec::build_encoded_settings_document(Default::default()),
            ),
            SettingsCatalogueOperationKind::ExportSettings,
        ),
        (
            SettingsCatalogueOutcome::Imported(build_settings_snapshot_apply_receipt(
                Default::default(),
            )),
            SettingsCatalogueOperationKind::ImportSettings,
        ),
        (
            SettingsCatalogueOutcome::RestoredBackup(build_settings_snapshot_apply_receipt(
                Default::default(),
            )),
            SettingsCatalogueOperationKind::RestoreBackup,
        ),
        (
            SettingsCatalogueOutcome::StoreRootMigrationPrepared(Box::new(
                build_store_root_migration_plan_descriptor(Default::default()),
            )),
            SettingsCatalogueOperationKind::PrepareStoreRootMigrationPlan,
        ),
        (
            SettingsCatalogueOutcome::ConsentTraceRecorded(build_consent_trace_batch_receipt(
                Default::default(),
            )),
            SettingsCatalogueOperationKind::RecordConsentTrace,
        ),
        (
            SettingsCatalogueOutcome::ConsentTrace(build_consent_trace_query_view(
                Default::default(),
            )),
            SettingsCatalogueOperationKind::ReadConsentTrace,
        ),
    ];
    for (outcome, expected_op) in outcome_pairs {
        assert_eq!(outcome.operation_kind(), expected_op);
    }

    // Act
    let mocked = poll_ready(mock_execute_settings_catalogue(
        &deps,
        params,
        SettingsCataloguePayload::QuerySchema(build_query_schema_request(Default::default())),
    ))
    .expect("mock_execute_settings_catalogue returns Ok");

    // Assert
    assert_eq!(
        mocked.operation_kind(),
        SettingsCatalogueOperationKind::QuerySchema
    );
} // catalogue_identifiers_project_and_admit_closed_sets_fail_closed
