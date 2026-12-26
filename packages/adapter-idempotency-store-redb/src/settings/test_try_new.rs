//! Unit tests proving `RedbIdempotencyStoreSettings::try_new` validation branches and accessors for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, LeaseDurationBoundsOverrides,
    MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS, MAX_SCAN_BATCH_RECORDS,
    MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS, RetentionAndLeasePolicyOverrides,
    RetentionBoundsOverrides, build_idempotency_namespace, build_lease_duration_bounds,
    build_retention_and_lease_policy, build_retention_bounds,
};

use super::interface::{
    MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS, MIN_SCAN_BATCH_RECORDS,
    RedbIdempotencyStoreSettings, RedbSettingKey, RedbSettingsAdmissionError,
};
use super::mock::{
    RedbIdempotencyStoreSettingsConstructorParamsOverrides,
    build_redb_idempotency_store_settings_constructor_params,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

/// Covers: XA-03@v2, BRANCH-SETTINGS-TRY-NEW-TIMING-POLICY-OUT-OF-BOUNDS
/// Contract: RedbIdempotencyStoreSettings::try_new refuses default_timing_policy violating lease_duration_bounds or retention_bounds by propagating IdempotencyStoreDeclarationError intact.
/// Arrange: four constructor-param variations placing default lease or retention below minimum or above maximum declared bounds.
/// Act: invoke RedbIdempotencyStoreSettings::try_new on each variation.
/// Assert: each returns exact Err(RedbSettingsAdmissionError::Declaration(expected)) and Error::source() downcasts to IdempotencyStoreDeclarationError.
#[test]
fn settings_try_new_refuses_timing_policy_outside_declared_bounds() {
    // Arrange
    let lease_bounds = build_lease_duration_bounds(LeaseDurationBoundsOverrides {
        min_millis: Some(5_000),
        max_millis: Some(10_000),
    });
    let retention_bounds = build_retention_bounds(RetentionBoundsOverrides {
        min_millis: Some(20_000),
        max_millis: Some(40_000),
    });
    let cases = [
        (
            "BRANCH-SETTINGS-TRY-NEW-TIMING-POLICY-OUT-OF-BOUNDS:lease-below-min",
            build_redb_idempotency_store_settings_constructor_params(
                RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                    lease_duration_bounds: Some(lease_bounds),
                    retention_bounds: Some(retention_bounds),
                    default_timing_policy: Some(build_retention_and_lease_policy(
                        RetentionAndLeasePolicyOverrides {
                            lease_duration_millis: Some(4_999),
                            retention_duration_millis: Some(25_000),
                        },
                    )),
                    ..Default::default()
                },
            ),
            IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds {
                min_millis: 5_000,
                max_millis: 10_000,
                actual_millis: 4_999,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-TIMING-POLICY-OUT-OF-BOUNDS:lease-above-max",
            build_redb_idempotency_store_settings_constructor_params(
                RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                    lease_duration_bounds: Some(lease_bounds),
                    retention_bounds: Some(retention_bounds),
                    default_timing_policy: Some(build_retention_and_lease_policy(
                        RetentionAndLeasePolicyOverrides {
                            lease_duration_millis: Some(10_001),
                            retention_duration_millis: Some(25_000),
                        },
                    )),
                    ..Default::default()
                },
            ),
            IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds {
                min_millis: 5_000,
                max_millis: 10_000,
                actual_millis: 10_001,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-TIMING-POLICY-OUT-OF-BOUNDS:retention-below-min",
            build_redb_idempotency_store_settings_constructor_params(
                RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                    lease_duration_bounds: Some(lease_bounds),
                    retention_bounds: Some(retention_bounds),
                    default_timing_policy: Some(build_retention_and_lease_policy(
                        RetentionAndLeasePolicyOverrides {
                            lease_duration_millis: Some(6_000),
                            retention_duration_millis: Some(19_999),
                        },
                    )),
                    ..Default::default()
                },
            ),
            IdempotencyStoreDeclarationError::RetentionDurationOutOfBounds {
                min_millis: 20_000,
                max_millis: 40_000,
                actual_millis: 19_999,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-TIMING-POLICY-OUT-OF-BOUNDS:retention-above-max",
            build_redb_idempotency_store_settings_constructor_params(
                RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                    lease_duration_bounds: Some(lease_bounds),
                    retention_bounds: Some(retention_bounds),
                    default_timing_policy: Some(build_retention_and_lease_policy(
                        RetentionAndLeasePolicyOverrides {
                            lease_duration_millis: Some(6_000),
                            retention_duration_millis: Some(40_001),
                        },
                    )),
                    ..Default::default()
                },
            ),
            IdempotencyStoreDeclarationError::RetentionDurationOutOfBounds {
                min_millis: 20_000,
                max_millis: 40_000,
                actual_millis: 40_001,
            },
        ),
    ];

    for (case_name, params, expected_decl_err) in cases {
        // Act
        let result = RedbIdempotencyStoreSettings::try_new(params);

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
} // settings_try_new_refuses_timing_policy_outside_declared_bounds

/// Covers: XA-03@v2, BRANCH-SETTINGS-TRY-NEW-CALL-DEADLINE-OUT-OF-BOUNDS@v2
/// Contract: RedbIdempotencyStoreSettings::try_new refuses call_deadline_millis outside MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS with CallDeadlineOutOfBounds and emits a secret-free warn event naming RedbSettingKey::CallDeadlineMillis.name() with zero duration fields.
/// Arrange: constructor params carrying call_deadline_millis at 0, 99, 60_001, and u64::MAX, and an armed telemetry_capture::capture guard targeting "adapter_idempotency_store_redb::settings".
/// Act: invoke RedbIdempotencyStoreSettings::try_new on each case under capture.
/// Assert: each returns exact Err(CallDeadlineOutOfBounds { min_millis: 100, max_millis: 60_000, actual_millis }) with source() == None and emits a WARN event naming member_id="redb" and setting="call_deadline_millis" without duration_millis.
#[test]
fn settings_try_new_refuses_call_deadline_outside_bounds() {
    // Arrange
    let cases = [
        (
            "BRANCH-SETTINGS-TRY-NEW-CALL-DEADLINE-OUT-OF-BOUNDS:zero",
            0_u64,
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-CALL-DEADLINE-OUT-OF-BOUNDS:below-min",
            99_u64,
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-CALL-DEADLINE-OUT-OF-BOUNDS:above-max",
            60_001_u64,
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-CALL-DEADLINE-OUT-OF-BOUNDS:u64-max",
            u64::MAX,
        ),
    ];

    for (case_name, bad_deadline) in cases {
        let params = build_redb_idempotency_store_settings_constructor_params(
            RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(bad_deadline),
                ..Default::default()
            },
        );
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_idempotency_store_redb::settings".to_owned()],
            max_records: 8,
        });

        // Act
        let result = RedbIdempotencyStoreSettings::try_new(params);
        let captured = guard.finish();

        // Assert
        assert_eq!(
            result,
            Err(RedbSettingsAdmissionError::CallDeadlineOutOfBounds {
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
                actual_millis: bad_deadline,
            }),
            "{case_name}"
        );
        if let Err(err) = result {
            assert!(err.source().is_none(), "{case_name}: no wrapped source");
        }
        assert_eq!(
            captured.events.len(),
            1,
            "{case_name}: expected one warn event"
        );
        let event = &captured.events[0];
        assert_eq!(event.level, tracing::Level::WARN, "{case_name}");
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name()),
            "{case_name}"
        );
        assert_eq!(
            event.field("setting"),
            Some(RedbSettingKey::CallDeadlineMillis.name()),
            "{case_name}"
        );
        assert!(event.field("duration_millis").is_none(), "{case_name}");
    }
} // settings_try_new_refuses_call_deadline_outside_bounds

/// Covers: XA-03@v2, BRANCH-SETTINGS-TRY-NEW-SCAN-BATCH-OUT-OF-BOUNDS@v2
/// Contract: RedbIdempotencyStoreSettings::try_new refuses max_scan_batch_records outside MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS with ScanBatchOutOfBounds and emits a secret-free warn event naming RedbSettingKey::MaxScanBatchRecords.name() with zero duration fields.
/// Arrange: constructor params carrying max_scan_batch_records at 0, 1_025, and u16::MAX, and an armed telemetry_capture::capture guard targeting "adapter_idempotency_store_redb::settings".
/// Act: invoke RedbIdempotencyStoreSettings::try_new on each case under capture.
/// Assert: each returns exact Err(ScanBatchOutOfBounds { min_records: 1, max_records: 1_024, actual_records }) with source() == None and emits a WARN event naming member_id="redb" and setting="max_scan_batch_records" without duration_millis.
#[test]
fn settings_try_new_refuses_scan_batch_outside_bounds() {
    // Arrange
    let cases = [
        (
            "BRANCH-SETTINGS-TRY-NEW-SCAN-BATCH-OUT-OF-BOUNDS:zero",
            0_u16,
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-SCAN-BATCH-OUT-OF-BOUNDS:above-max",
            1_025_u16,
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-SCAN-BATCH-OUT-OF-BOUNDS:u16-max",
            u16::MAX,
        ),
    ];

    for (case_name, bad_batch) in cases {
        let params = build_redb_idempotency_store_settings_constructor_params(
            RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                max_scan_batch_records: Some(bad_batch),
                ..Default::default()
            },
        );
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_idempotency_store_redb::settings".to_owned()],
            max_records: 8,
        });

        // Act
        let result = RedbIdempotencyStoreSettings::try_new(params);
        let captured = guard.finish();

        // Assert
        assert_eq!(
            result,
            Err(RedbSettingsAdmissionError::ScanBatchOutOfBounds {
                min_records: MIN_SCAN_BATCH_RECORDS,
                max_records: MAX_SCAN_BATCH_RECORDS,
                actual_records: u64::from(bad_batch),
            }),
            "{case_name}"
        );
        if let Err(err) = result {
            assert!(err.source().is_none(), "{case_name}: no wrapped source");
        }
        assert_eq!(
            captured.events.len(),
            1,
            "{case_name}: expected one warn event"
        );
        let event = &captured.events[0];
        assert_eq!(event.level, tracing::Level::WARN, "{case_name}");
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name()),
            "{case_name}"
        );
        assert_eq!(
            event.field("setting"),
            Some(RedbSettingKey::MaxScanBatchRecords.name()),
            "{case_name}"
        );
        assert!(event.field("duration_millis").is_none(), "{case_name}");
    }
} // settings_try_new_refuses_scan_batch_outside_bounds

/// Covers: XA-03@v2, BRANCH-SETTINGS-TRY-NEW-PLAN-PARAMS-INVALID
/// Contract: RedbIdempotencyStoreSettings::try_new propagates IdempotencyStorePlanParams::try_new refusals intact when admitted_tables or admitted_operations is empty or table-inconsistent.
/// Arrange: constructor params with empty tables, empty operations, stage op missing StageLeasesAndOutcomes, and saga op missing SagaRuns.
/// Act: invoke RedbIdempotencyStoreSettings::try_new on each case.
/// Assert: each returns exact Err(RedbSettingsAdmissionError::Declaration(expected)) and Error::source() downcasts to IdempotencyStoreDeclarationError.
#[test]
fn settings_try_new_refuses_invalid_plan_params_and_preserves_declaration_source() {
    // Arrange
    let cases = [
        (
            "BRANCH-SETTINGS-TRY-NEW-PLAN-PARAMS-INVALID:empty-tables",
            build_redb_idempotency_store_settings_constructor_params(
                RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                    admitted_tables: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            IdempotencyStoreDeclarationError::EmptyAdmittedSet,
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-PLAN-PARAMS-INVALID:empty-operations",
            build_redb_idempotency_store_settings_constructor_params(
                RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                    admitted_operations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            IdempotencyStoreDeclarationError::EmptyAdmittedSet,
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-PLAN-PARAMS-INVALID:stage-op-without-stage-table",
            build_redb_idempotency_store_settings_constructor_params(
                RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                    admitted_tables: Some(BTreeSet::from([IdempotencyRecordTableKind::SagaRuns])),
                    admitted_operations: Some(BTreeSet::from([
                        IdempotencyStoreOperationKind::AcquireStageLease,
                    ])),
                    ..Default::default()
                },
            ),
            IdempotencyStoreDeclarationError::OperationTableNotAdmitted {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-PLAN-PARAMS-INVALID:saga-op-without-saga-table",
            build_redb_idempotency_store_settings_constructor_params(
                RedbIdempotencyStoreSettingsConstructorParamsOverrides {
                    admitted_tables: Some(BTreeSet::from([
                        IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    ])),
                    admitted_operations: Some(BTreeSet::from([
                        IdempotencyStoreOperationKind::CheckpointSagaRun,
                    ])),
                    ..Default::default()
                },
            ),
            IdempotencyStoreDeclarationError::OperationTableNotAdmitted {
                operation_kind: IdempotencyStoreOperationKind::CheckpointSagaRun,
                required_table: IdempotencyRecordTableKind::SagaRuns,
            },
        ),
    ];

    for (case_name, params, expected_decl_err) in cases {
        // Act
        let result = RedbIdempotencyStoreSettings::try_new(params);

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
} // settings_try_new_refuses_invalid_plan_params_and_preserves_declaration_source

/// Covers: XA-03@v2, BRANCH-SETTINGS-TRY-NEW-VALID-AND-ACCESSORS
/// Contract: RedbIdempotencyStoreSettings::try_new constructs validated settings at min, default, and max bounds and exposes member_identifier() == Redb plus every admitted field verbatim.
/// Arrange: three valid constructor-parameter sets spanning min boundaries, shipped defaults, and max boundaries.
/// Act: construct each via RedbIdempotencyStoreSettings::try_new and inspect every accessor.
/// Assert: member_identifier() equals IdempotencyStoreIdentifier::Redb and all accessors equal the admitted inputs.
#[test]
fn settings_try_new_admits_valid_extrema_and_exposes_exact_accessors() {
    // Arrange
    let min_params = build_redb_idempotency_store_settings_constructor_params(
        RedbIdempotencyStoreSettingsConstructorParamsOverrides {
            namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
                namespace: Some("a".to_owned()),
            })),
            admitted_tables: Some(BTreeSet::from([IdempotencyRecordTableKind::SagaRuns])),
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::CheckpointSagaRun,
            ])),
            lease_duration_bounds: Some(build_lease_duration_bounds(
                LeaseDurationBoundsOverrides {
                    min_millis: Some(MIN_LEASE_DURATION_MILLIS),
                    max_millis: Some(MIN_LEASE_DURATION_MILLIS),
                },
            )),
            retention_bounds: Some(build_retention_bounds(RetentionBoundsOverrides {
                min_millis: Some(MIN_RETENTION_DURATION_MILLIS),
                max_millis: Some(MIN_RETENTION_DURATION_MILLIS),
            })),
            default_timing_policy: Some(build_retention_and_lease_policy(
                RetentionAndLeasePolicyOverrides {
                    lease_duration_millis: Some(MIN_LEASE_DURATION_MILLIS),
                    retention_duration_millis: Some(MIN_RETENTION_DURATION_MILLIS),
                },
            )),
            call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
            max_scan_batch_records: Some(MIN_SCAN_BATCH_RECORDS),
        },
    );
    let max_params = build_redb_idempotency_store_settings_constructor_params(
        RedbIdempotencyStoreSettingsConstructorParamsOverrides {
            admitted_tables: Some(IdempotencyRecordTableKind::ALL.into_iter().collect()),
            admitted_operations: Some(IdempotencyStoreOperationKind::ALL.into_iter().collect()),
            lease_duration_bounds: Some(build_lease_duration_bounds(
                LeaseDurationBoundsOverrides {
                    min_millis: Some(MAX_LEASE_DURATION_MILLIS),
                    max_millis: Some(MAX_LEASE_DURATION_MILLIS),
                },
            )),
            retention_bounds: Some(build_retention_bounds(RetentionBoundsOverrides {
                min_millis: Some(MAX_RETENTION_DURATION_MILLIS),
                max_millis: Some(MAX_RETENTION_DURATION_MILLIS),
            })),
            default_timing_policy: Some(build_retention_and_lease_policy(
                RetentionAndLeasePolicyOverrides {
                    lease_duration_millis: Some(MAX_LEASE_DURATION_MILLIS),
                    retention_duration_millis: Some(MAX_RETENTION_DURATION_MILLIS),
                },
            )),
            call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
            max_scan_batch_records: Some(MAX_SCAN_BATCH_RECORDS),
            ..Default::default()
        },
    );
    let default_params =
        build_redb_idempotency_store_settings_constructor_params(Default::default());

    for (case_name, params) in [
        ("min-extrema", min_params),
        ("shipped-defaults", default_params),
        ("max-extrema", max_params),
    ] {
        let expected_namespace = params.namespace.clone();
        let expected_tables = params.admitted_tables.clone();
        let expected_operations = params.admitted_operations.clone();
        let expected_lease_bounds = params.lease_duration_bounds;
        let expected_retention_bounds = params.retention_bounds;
        let expected_policy = params.default_timing_policy;
        let expected_deadline = params.call_deadline_millis;
        let expected_scan_batch = params.max_scan_batch_records;

        // Act
        let admitted = RedbIdempotencyStoreSettings::try_new(params);

        // Assert
        assert!(admitted.is_ok(), "{case_name}: expected Ok");
        if let Ok(settings) = admitted {
            assert_eq!(
                settings.member_identifier(),
                IdempotencyStoreIdentifier::Redb,
                "{case_name}"
            );
            assert_eq!(
                settings.plan_params().namespace(),
                &expected_namespace,
                "{case_name}"
            );
            assert_eq!(
                settings.plan_params().admitted_tables(),
                &expected_tables,
                "{case_name}"
            );
            assert_eq!(
                settings.plan_params().admitted_operations(),
                &expected_operations,
                "{case_name}"
            );
            assert_eq!(
                settings.plan_params().timing_policy(),
                expected_policy,
                "{case_name}"
            );
            assert_eq!(
                settings.lease_duration_bounds(),
                expected_lease_bounds,
                "{case_name}"
            );
            assert_eq!(
                settings.retention_bounds(),
                expected_retention_bounds,
                "{case_name}"
            );
            assert_eq!(
                settings.call_deadline_millis(),
                expected_deadline,
                "{case_name}"
            );
            assert_eq!(
                settings.max_scan_batch_records(),
                expected_scan_batch,
                "{case_name}"
            );
        }
    }
} // settings_try_new_admits_valid_extrema_and_exposes_exact_accessors
