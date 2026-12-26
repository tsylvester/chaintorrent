//! Unit tests proving declaration validation refusals, operational bounds, and valid defaults/explicit admission for [`super::admit_redb_idempotency_store_settings`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreDomain, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    MAX_LEASE_DURATION_MILLIS, MAX_NAMESPACE_BYTE_LENGTH, MAX_RETENTION_DURATION_MILLIS,
    MAX_SCAN_BATCH_RECORDS, MIN_LEASE_DURATION_MILLIS, MIN_NAMESPACE_BYTE_LENGTH,
    MIN_RETENTION_DURATION_MILLIS, build_idempotency_namespace,
};

use super::admit_redb_idempotency_store_settings;
use super::interface::{
    AdmitRedbIdempotencyStoreSettingsFn, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_LEASE_DURATION_MILLIS, DEFAULT_MAX_LEASE_DURATION_MILLIS,
    DEFAULT_MAX_RETENTION_DURATION_MILLIS, DEFAULT_MIN_LEASE_DURATION_MILLIS,
    DEFAULT_MIN_RETENTION_DURATION_MILLIS, DEFAULT_RETENTION_DURATION_MILLIS,
    DEFAULT_SCAN_BATCH_RECORDS, MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS,
    MIN_SCAN_BATCH_RECORDS, RedbSettingKey, RedbSettingsAdmissionError,
};
use super::mock::{
    RedbSettingsJsonDocumentCorruptions, RedbSettingsJsonDocumentOverrides,
    build_admit_redb_idempotency_store_settings_deps,
    build_admit_redb_idempotency_store_settings_params, build_redb_idempotency_store_settings,
    build_redb_settings_json_document, invalidate_redb_settings_json_document,
    mock_admit_redb_idempotency_store_settings,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

/// Covers: XA-03@v2, BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED
/// Contract: admit_redb_idempotency_store_settings propagates upstream idempotency_store_port::declaration constructor refusals unchanged inside RedbSettingsAdmissionError::Declaration.
/// Arrange: table covering invalid namespace, unknown table/operation names, invalid lease/retention bounds, retention < lease, policy outside bounds, empty capability sets, and table-operation mismatch.
/// Act: invoke admit_redb_idempotency_store_settings on each document.
/// Assert: each returns exact Err(Declaration(expected)) and Error::source() downcasts to IdempotencyStoreDeclarationError.
#[test]
fn admit_propagates_upstream_declaration_validation_refusals_intact() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let cases = [
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:empty-namespace",
            BTreeMap::from([(
                RedbSettingKey::Namespace.name().to_owned(),
                serde_json::json!(""),
            )]),
            IdempotencyStoreDeclarationError::NamespaceLengthOutOfBounds {
                min_bytes: MIN_NAMESPACE_BYTE_LENGTH,
                max_bytes: MAX_NAMESPACE_BYTE_LENGTH,
                actual_bytes: 0,
            },
        ),
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:invalid-namespace-syntax",
            BTreeMap::from([(
                RedbSettingKey::Namespace.name().to_owned(),
                serde_json::json!("surface..stage"),
            )]),
            IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
        ),
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:unknown-table-name",
            BTreeMap::from([(
                RedbSettingKey::AdmittedTables.name().to_owned(),
                serde_json::json!(["nonexistent_table"]),
            )]),
            IdempotencyStoreDeclarationError::UnknownIdentifierName {
                domain: IdempotencyStoreDomain::RecordTable,
                unrecognized_name: "nonexistent_table".to_owned(),
            },
        ),
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:unknown-operation-name",
            BTreeMap::from([(
                RedbSettingKey::AdmittedOperations.name().to_owned(),
                serde_json::json!(["nonexistent_operation"]),
            )]),
            IdempotencyStoreDeclarationError::UnknownIdentifierName {
                domain: IdempotencyStoreDomain::StoreOperation,
                unrecognized_name: "nonexistent_operation".to_owned(),
            },
        ),
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:invalid-lease-bounds",
            BTreeMap::from([
                (
                    RedbSettingKey::MinLeaseDurationMillis.name().to_owned(),
                    serde_json::json!(50_u64),
                ),
                (
                    RedbSettingKey::MaxLeaseDurationMillis.name().to_owned(),
                    serde_json::json!(1_000_u64),
                ),
            ]),
            IdempotencyStoreDeclarationError::LeaseBoundsInvalid {
                min_millis: 50,
                max_millis: 1_000,
            },
        ),
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:invalid-retention-bounds",
            BTreeMap::from([
                (
                    RedbSettingKey::MinRetentionDurationMillis.name().to_owned(),
                    serde_json::json!(50_000_u64),
                ),
                (
                    RedbSettingKey::MaxRetentionDurationMillis.name().to_owned(),
                    serde_json::json!(10_000_u64),
                ),
            ]),
            IdempotencyStoreDeclarationError::RetentionBoundsInvalid {
                min_millis: 50_000,
                max_millis: 10_000,
            },
        ),
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:retention-shorter-than-lease",
            BTreeMap::from([
                (
                    RedbSettingKey::DefaultLeaseDurationMillis.name().to_owned(),
                    serde_json::json!(50_000_u64),
                ),
                (
                    RedbSettingKey::DefaultRetentionDurationMillis
                        .name()
                        .to_owned(),
                    serde_json::json!(10_000_u64),
                ),
            ]),
            IdempotencyStoreDeclarationError::RetentionShorterThanLease {
                lease_duration_millis: 50_000,
                retention_duration_millis: 10_000,
            },
        ),
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:policy-outside-bounds",
            BTreeMap::from([
                (
                    RedbSettingKey::MaxLeaseDurationMillis.name().to_owned(),
                    serde_json::json!(20_000_u64),
                ),
                (
                    RedbSettingKey::DefaultLeaseDurationMillis.name().to_owned(),
                    serde_json::json!(30_000_u64),
                ),
            ]),
            IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds {
                min_millis: DEFAULT_MIN_LEASE_DURATION_MILLIS,
                max_millis: 20_000,
                actual_millis: 30_000,
            },
        ),
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:empty-tables",
            BTreeMap::from([(
                RedbSettingKey::AdmittedTables.name().to_owned(),
                serde_json::json!([]),
            )]),
            IdempotencyStoreDeclarationError::EmptyAdmittedSet,
        ),
        (
            "BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED:operation-table-not-admitted",
            BTreeMap::from([
                (
                    RedbSettingKey::AdmittedTables.name().to_owned(),
                    serde_json::json!(["saga_runs"]),
                ),
                (
                    RedbSettingKey::AdmittedOperations.name().to_owned(),
                    serde_json::json!(["acquire_stage_lease"]),
                ),
            ]),
            IdempotencyStoreDeclarationError::OperationTableNotAdmitted {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            },
        ),
    ];

    for (case_name, overrides, expected_decl_err) in cases {
        let corrupted =
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                field_overrides: overrides,
                ..Default::default()
            });

        // Act
        let result = admit_redb_idempotency_store_settings(&deps, params, corrupted);

        // Assert
        assert_eq!(
            result,
            Err(RedbSettingsAdmissionError::Declaration(
                expected_decl_err.clone()
            )),
            "{case_name}"
        );
        if let Err(err) = result {
            let recovered = err
                .source()
                .and_then(|source| source.downcast_ref::<IdempotencyStoreDeclarationError>());
            assert_eq!(recovered, Some(&expected_decl_err), "{case_name}: source()");
        }
    }
} // admit_propagates_upstream_declaration_validation_refusals_intact

/// Covers: XA-03@v2, BRANCH-ADMIT-OPERATIONAL-BOUND-REFUSED@v2
/// Contract: admit_redb_idempotency_store_settings refuses out-of-bounds call_deadline_millis and max_scan_batch_records (including u64 values exceeding u16::MAX prior to narrowing) and emits secret-free warn events naming the governing setting key with zero duration fields.
/// Arrange: JSON documents with call_deadline_millis at 0, 99, 60_001, u64::MAX and max_scan_batch_records at 0, 1_025, 70_000, u64::MAX, and an armed telemetry_capture::capture guard targeting "adapter_idempotency_store_redb::settings".
/// Act: invoke admit_redb_idempotency_store_settings on each document under capture.
/// Assert: each returns exact Err(CallDeadlineOutOfBounds { .. }) or Err(ScanBatchOutOfBounds { .. }) and emits a WARN event naming member_id="redb" and the governing setting without duration_millis.
#[test]
fn admit_refuses_out_of_bounds_call_deadline_and_scan_batch_including_above_u16_max() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());

    for bad_deadline in [0_u64, 99_u64, 60_001_u64, u64::MAX] {
        let corrupted =
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                field_overrides: BTreeMap::from([(
                    RedbSettingKey::CallDeadlineMillis.name().to_owned(),
                    serde_json::Value::Number(bad_deadline.into()),
                )]),
                ..Default::default()
            });
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_idempotency_store_redb::settings".to_owned()],
            max_records: 8,
        });

        // Act
        let result = admit_redb_idempotency_store_settings(&deps, params, corrupted);
        let captured = guard.finish();

        // Assert
        assert_eq!(
            result,
            Err(RedbSettingsAdmissionError::CallDeadlineOutOfBounds {
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
                actual_millis: bad_deadline,
            }),
            "call_deadline_millis={bad_deadline}"
        );
        assert_eq!(captured.events.len(), 1);
        let event = &captured.events[0];
        assert_eq!(event.level, tracing::Level::WARN);
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name())
        );
        assert_eq!(
            event.field("setting"),
            Some(RedbSettingKey::CallDeadlineMillis.name())
        );
        assert!(event.field("duration_millis").is_none());
    }

    for bad_scan_batch in [0_u64, 1_025_u64, 70_000_u64, u64::MAX] {
        let corrupted =
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                field_overrides: BTreeMap::from([(
                    RedbSettingKey::MaxScanBatchRecords.name().to_owned(),
                    serde_json::Value::Number(bad_scan_batch.into()),
                )]),
                ..Default::default()
            });
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_idempotency_store_redb::settings".to_owned()],
            max_records: 8,
        });

        // Act
        let result = admit_redb_idempotency_store_settings(&deps, params, corrupted);
        let captured = guard.finish();

        // Assert
        assert_eq!(
            result,
            Err(RedbSettingsAdmissionError::ScanBatchOutOfBounds {
                min_records: MIN_SCAN_BATCH_RECORDS,
                max_records: MAX_SCAN_BATCH_RECORDS,
                actual_records: bad_scan_batch,
            }),
            "max_scan_batch_records={bad_scan_batch}"
        );
        assert_eq!(captured.events.len(), 1);
        let event = &captured.events[0];
        assert_eq!(event.level, tracing::Level::WARN);
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name())
        );
        assert_eq!(
            event.field("setting"),
            Some(RedbSettingKey::MaxScanBatchRecords.name())
        );
        assert!(event.field("duration_millis").is_none());
    }
} // admit_refuses_out_of_bounds_call_deadline_and_scan_batch_including_above_u16_max

/// Covers: XA-03@v2, BRANCH-ADMIT-DEFAULTS-AND-EXPLICIT-SETTINGS-VALID
/// Contract: admit_redb_idempotency_store_settings narrows required-only, partial-override, and explicit boundary JSON documents into validated RedbIdempotencyStoreSettings and matches AdmitRedbIdempotencyStoreSettingsFn.
/// Arrange: required-only JSON document, partial-override JSON document, full explicit max-bounds JSON document, and function-pointer binding to both production and mock functions.
/// Act: admit each document via AdmitRedbIdempotencyStoreSettingsFn and invoke mock_admit_redb_idempotency_store_settings.
/// Assert: required-only applies all eight shipped defaults, explicit overrides are preserved verbatim, member_identifier() is Redb, and the mock matches built default settings.
#[test]
fn admit_accepts_shipped_defaults_partial_overrides_and_explicit_boundary_settings() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let production_fn: AdmitRedbIdempotencyStoreSettingsFn = admit_redb_idempotency_store_settings;
    let mock_fn: AdmitRedbIdempotencyStoreSettingsFn = mock_admit_redb_idempotency_store_settings;

    let required_only = build_redb_settings_json_document(RedbSettingsJsonDocumentOverrides {
        min_lease_duration_millis: Some(None),
        max_lease_duration_millis: Some(None),
        min_retention_duration_millis: Some(None),
        max_retention_duration_millis: Some(None),
        default_lease_duration_millis: Some(None),
        default_retention_duration_millis: Some(None),
        call_deadline_millis: Some(None),
        max_scan_batch_records: Some(None),
        ..Default::default()
    });
    let partial_override = build_redb_settings_json_document(RedbSettingsJsonDocumentOverrides {
        namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some("saga.coordinator.run".to_owned()),
        })),
        admitted_tables: Some(BTreeSet::from([IdempotencyRecordTableKind::SagaRuns])),
        admitted_operations: Some(BTreeSet::from([
            IdempotencyStoreOperationKind::CheckpointSagaRun,
            IdempotencyStoreOperationKind::ListLapsedRecords,
        ])),
        min_lease_duration_millis: Some(None),
        max_lease_duration_millis: Some(None),
        min_retention_duration_millis: Some(None),
        max_retention_duration_millis: Some(None),
        default_lease_duration_millis: Some(Some(15_000)),
        default_retention_duration_millis: Some(None),
        call_deadline_millis: Some(Some(12_500)),
        max_scan_batch_records: Some(Some(256)),
    });
    let explicit_extrema = build_redb_settings_json_document(RedbSettingsJsonDocumentOverrides {
        admitted_tables: Some(IdempotencyRecordTableKind::ALL.into_iter().collect()),
        admitted_operations: Some(IdempotencyStoreOperationKind::ALL.into_iter().collect()),
        min_lease_duration_millis: Some(Some(MIN_LEASE_DURATION_MILLIS)),
        max_lease_duration_millis: Some(Some(MAX_LEASE_DURATION_MILLIS)),
        min_retention_duration_millis: Some(Some(MIN_RETENTION_DURATION_MILLIS)),
        max_retention_duration_millis: Some(Some(MAX_RETENTION_DURATION_MILLIS)),
        default_lease_duration_millis: Some(Some(MAX_LEASE_DURATION_MILLIS)),
        default_retention_duration_millis: Some(Some(MAX_RETENTION_DURATION_MILLIS)),
        call_deadline_millis: Some(Some(MAX_CALL_DEADLINE_MILLIS)),
        max_scan_batch_records: Some(Some(MAX_SCAN_BATCH_RECORDS)),
        ..Default::default()
    });

    // Act
    let defaulted = production_fn(&deps, params, required_only.clone());
    let partial = production_fn(&deps, params, partial_override);
    let extrema = production_fn(&deps, params, explicit_extrema);
    let mocked = mock_fn(&deps, params, required_only);

    // Assert
    let expected_default = build_redb_idempotency_store_settings(Default::default());
    assert_eq!(defaulted, Ok(expected_default.clone()));
    assert_eq!(mocked, Ok(expected_default));
    if let Ok(settings) = defaulted {
        assert_eq!(
            settings.member_identifier(),
            IdempotencyStoreIdentifier::Redb
        );
        assert_eq!(
            settings.lease_duration_bounds().min_millis(),
            DEFAULT_MIN_LEASE_DURATION_MILLIS
        );
        assert_eq!(
            settings.lease_duration_bounds().max_millis(),
            DEFAULT_MAX_LEASE_DURATION_MILLIS
        );
        assert_eq!(
            settings.retention_bounds().min_millis(),
            DEFAULT_MIN_RETENTION_DURATION_MILLIS
        );
        assert_eq!(
            settings.retention_bounds().max_millis(),
            DEFAULT_MAX_RETENTION_DURATION_MILLIS
        );
        assert_eq!(
            settings
                .plan_params()
                .timing_policy()
                .lease_duration_millis(),
            DEFAULT_LEASE_DURATION_MILLIS
        );
        assert_eq!(
            settings
                .plan_params()
                .timing_policy()
                .retention_duration_millis(),
            DEFAULT_RETENTION_DURATION_MILLIS
        );
        assert_eq!(
            settings.call_deadline_millis(),
            DEFAULT_CALL_DEADLINE_MILLIS
        );
        assert_eq!(
            settings.max_scan_batch_records(),
            DEFAULT_SCAN_BATCH_RECORDS
        );
    }

    assert!(partial.is_ok());
    if let Ok(settings) = partial {
        assert_eq!(
            settings.plan_params().namespace().as_str(),
            "saga.coordinator.run"
        );
        assert_eq!(
            settings.plan_params().admitted_tables(),
            &BTreeSet::from([IdempotencyRecordTableKind::SagaRuns])
        );
        assert_eq!(
            settings
                .plan_params()
                .timing_policy()
                .lease_duration_millis(),
            15_000
        );
        assert_eq!(
            settings
                .plan_params()
                .timing_policy()
                .retention_duration_millis(),
            DEFAULT_RETENTION_DURATION_MILLIS
        );
        assert_eq!(settings.call_deadline_millis(), 12_500);
        assert_eq!(settings.max_scan_batch_records(), 256);
    }

    assert!(extrema.is_ok());
    if let Ok(settings) = extrema {
        assert_eq!(
            settings.plan_params().admitted_tables().len(),
            IdempotencyRecordTableKind::ALL.len()
        );
        assert_eq!(
            settings.plan_params().admitted_operations().len(),
            IdempotencyStoreOperationKind::ALL.len()
        );
        assert_eq!(settings.call_deadline_millis(), MAX_CALL_DEADLINE_MILLIS);
        assert_eq!(settings.max_scan_batch_records(), MAX_SCAN_BATCH_RECORDS);
    }
} // admit_accepts_shipped_defaults_partial_overrides_and_explicit_boundary_settings
