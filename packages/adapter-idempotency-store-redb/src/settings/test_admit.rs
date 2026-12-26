//! Unit tests proving structural, key, type, array-length, and duplicate refusals for [`super::admit_redb_idempotency_store_settings`].

use std::collections::{BTreeMap, BTreeSet};

use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use super::admit_redb_idempotency_store_settings;
use super::interface::{
    ExpectedJsonValueKind, JsonValueKind, MAX_ADMITTED_OPERATIONS_ENTRIES,
    MAX_ADMITTED_TABLES_ENTRIES, MAX_SETTINGS_OBJECT_KEYS, RedbSettingKey,
    RedbSettingsAdmissionError,
};
use super::mock::{
    AdmitRedbIdempotencyStoreSettingsDepsOverrides,
    AdmitRedbIdempotencyStoreSettingsParamsOverrides, RedbSettingsJsonDocumentCorruptions,
    build_admit_redb_idempotency_store_settings_deps,
    build_admit_redb_idempotency_store_settings_params, invalidate_redb_settings_json_document,
};

/// Covers: XA-03@v2, BRANCH-ADMIT-DOCUMENT-NOT-OBJECT
/// Contract: admit_redb_idempotency_store_settings classifies non-object JSON payloads (Null, Bool, Number, String, Array) into JsonValueKind and fails closed with DocumentNotObject.
/// Arrange: five non-object JSON documents paired with their expected JsonValueKind.
/// Act: invoke admit_redb_idempotency_store_settings on each document.
/// Assert: each returns exact Err(RedbSettingsAdmissionError::DocumentNotObject { actual_kind }).
#[test]
fn admit_refuses_all_non_object_json_documents() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(
        AdmitRedbIdempotencyStoreSettingsDepsOverrides::default(),
    );
    let params = build_admit_redb_idempotency_store_settings_params(
        AdmitRedbIdempotencyStoreSettingsParamsOverrides::default(),
    );
    let cases = [
        (
            "BRANCH-ADMIT-DOCUMENT-NOT-OBJECT:null",
            serde_json::Value::Null,
            JsonValueKind::Null,
        ),
        (
            "BRANCH-ADMIT-DOCUMENT-NOT-OBJECT:boolean",
            serde_json::Value::Bool(false),
            JsonValueKind::Boolean,
        ),
        (
            "BRANCH-ADMIT-DOCUMENT-NOT-OBJECT:number",
            serde_json::json!(42),
            JsonValueKind::Number,
        ),
        (
            "BRANCH-ADMIT-DOCUMENT-NOT-OBJECT:string",
            serde_json::Value::String("redb".to_owned()),
            JsonValueKind::Text,
        ),
        (
            "BRANCH-ADMIT-DOCUMENT-NOT-OBJECT:array",
            serde_json::Value::Array(Vec::new()),
            JsonValueKind::Array,
        ),
    ];

    for (case_name, document, expected_kind) in cases {
        let corrupted =
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                replacement_document: Some(document),
                ..Default::default()
            });

        // Act
        let result = admit_redb_idempotency_store_settings(&deps, params, corrupted);

        // Assert
        assert_eq!(
            result,
            Err(RedbSettingsAdmissionError::DocumentNotObject {
                actual_kind: expected_kind,
            }),
            "{case_name}"
        );
    }
} // admit_refuses_all_non_object_json_documents

/// Covers: XA-03@v2, BRANCH-ADMIT-OBJECT-KEY-COUNT-EXCEEDS-MAXIMUM@v2
/// Contract: admit_redb_idempotency_store_settings refuses top-level JSON objects with more than MAX_SETTINGS_OBJECT_KEYS keys before per-key validation and emits a secret-free warn event naming IdempotencyStoreIdentifier::Redb.name() with zero duration fields.
/// Arrange: JSON objects holding 12 keys (one beyond MAX_SETTINGS_OBJECT_KEYS) and 15 keys (including unknown keys), and an armed telemetry_capture::capture guard targeting "adapter_idempotency_store_redb::settings".
/// Act: invoke admit_redb_idempotency_store_settings on each oversized object under capture.
/// Assert: each returns exact Err(ObjectKeyCountExceedsMaximum { actual_keys, max_keys: MAX_SETTINGS_OBJECT_KEYS }) and emits a WARN event naming member_id="redb" without duration_millis.
#[test]
fn admit_refuses_object_with_more_than_max_keys_before_key_scan() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let twelve_keys = invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
        extra_entries: BTreeMap::from([("extra_12".to_owned(), serde_json::json!(true))]),
        ..Default::default()
    });
    let fifteen_keys =
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            extra_entries: BTreeMap::from([
                ("extra_1".to_owned(), serde_json::json!(1)),
                ("extra_2".to_owned(), serde_json::json!(2)),
                ("extra_3".to_owned(), serde_json::json!(3)),
                ("extra_4".to_owned(), serde_json::json!(4)),
            ]),
            ..Default::default()
        });
    let guard = arm(ArmCaptureParams {
        targets: vec!["adapter_idempotency_store_redb::settings".to_owned()],
        max_records: 8,
    });

    // Act
    let twelve_result = admit_redb_idempotency_store_settings(&deps, params, twelve_keys);
    let fifteen_result = admit_redb_idempotency_store_settings(&deps, params, fifteen_keys);
    let captured = guard.finish();

    // Assert
    assert_eq!(
        twelve_result,
        Err(RedbSettingsAdmissionError::ObjectKeyCountExceedsMaximum {
            actual_keys: 12,
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        })
    );
    assert_eq!(
        fifteen_result,
        Err(RedbSettingsAdmissionError::ObjectKeyCountExceedsMaximum {
            actual_keys: 15,
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        })
    );
    assert_eq!(captured.events.len(), 2);
    for (event, expected_keys) in captured.events.iter().zip(["12", "15"]) {
        assert_eq!(event.level, tracing::Level::WARN);
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name())
        );
        assert_eq!(event.field("actual_keys"), Some(expected_keys));
        assert!(event.field("duration_millis").is_none());
    }
} // admit_refuses_object_with_more_than_max_keys_before_key_scan

/// Covers: XA-03@v2, BRANCH-ADMIT-UNKNOWN-SETTING-KEY
/// Contract: admit_redb_idempotency_store_settings scans keys in serde_json::Map order and refuses any unrecognized key closed before required-key checks.
/// Arrange: bounded JSON objects containing an unrecognized key alongside valid keys and an object omitting required keys with an unrecognized key.
/// Act: invoke admit_redb_idempotency_store_settings on both documents.
/// Assert: each returns exact Err(UnknownSettingKey { unrecognized_key }).
#[test]
fn admit_refuses_unknown_setting_key_within_key_count_limit() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let with_unknown =
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            remove_keys: BTreeSet::from([RedbSettingKey::MaxScanBatchRecords.name().to_owned()]),
            extra_entries: BTreeMap::from([("db_path".to_owned(), serde_json::json!("/tmp/db"))]),
            ..Default::default()
        });
    let only_unknown = serde_json::json!({ "unknown_flag": true });

    // Act
    let first = admit_redb_idempotency_store_settings(&deps, params, with_unknown);
    let second = admit_redb_idempotency_store_settings(&deps, params, only_unknown);

    // Assert
    assert_eq!(
        first,
        Err(RedbSettingsAdmissionError::UnknownSettingKey {
            unrecognized_key: "db_path".to_owned(),
        })
    );
    assert_eq!(
        second,
        Err(RedbSettingsAdmissionError::UnknownSettingKey {
            unrecognized_key: "unknown_flag".to_owned(),
        })
    );
} // admit_refuses_unknown_setting_key_within_key_count_limit

/// Covers: XA-03@v2, BRANCH-ADMIT-MISSING-REQUIRED-SETTING
/// Contract: admit_redb_idempotency_store_settings checks Namespace, AdmittedTables, and AdmittedOperations in declaration order and refuses any missing required key without defaulting authority.
/// Arrange: JSON documents omitting each required key individually plus an empty JSON object omitting all three.
/// Act: invoke admit_redb_idempotency_store_settings on each document.
/// Assert: each returns exact Err(MissingRequiredSetting { key }) matching declaration order.
#[test]
fn admit_refuses_missing_required_least_authority_keys_in_declaration_order() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let cases = [
        (
            "BRANCH-ADMIT-MISSING-REQUIRED-SETTING:empty-object",
            serde_json::json!({}),
            RedbSettingKey::Namespace,
        ),
        (
            "BRANCH-ADMIT-MISSING-REQUIRED-SETTING:missing-namespace",
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                remove_keys: BTreeSet::from([RedbSettingKey::Namespace.name().to_owned()]),
                ..Default::default()
            }),
            RedbSettingKey::Namespace,
        ),
        (
            "BRANCH-ADMIT-MISSING-REQUIRED-SETTING:missing-admitted-tables",
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                remove_keys: BTreeSet::from([RedbSettingKey::AdmittedTables.name().to_owned()]),
                ..Default::default()
            }),
            RedbSettingKey::AdmittedTables,
        ),
        (
            "BRANCH-ADMIT-MISSING-REQUIRED-SETTING:missing-admitted-operations",
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                remove_keys: BTreeSet::from([RedbSettingKey::AdmittedOperations.name().to_owned()]),
                ..Default::default()
            }),
            RedbSettingKey::AdmittedOperations,
        ),
    ];

    for (case_name, document, expected_key) in cases {
        // Act
        let result = admit_redb_idempotency_store_settings(&deps, params, document);

        // Assert
        assert_eq!(
            result,
            Err(RedbSettingsAdmissionError::MissingRequiredSetting { key: expected_key }),
            "{case_name}"
        );
    }
} // admit_refuses_missing_required_least_authority_keys_in_declaration_order

/// Covers: XA-03@v2, BRANCH-ADMIT-INVALID-FIELD-TYPE
/// Contract: admit_redb_idempotency_store_settings refuses field and array-element type mismatches with exact (key, expected_kind, actual_kind) before domain admission.
/// Arrange: table covering non-string namespace, non-array tables/operations, non-string array elements, negative/float/non-numeric u64 settings, and type mismatch paired with invalid namespace syntax.
/// Act: invoke admit_redb_idempotency_store_settings on each corrupted document.
/// Assert: each returns exact Err(InvalidFieldType { key, expected_kind, actual_kind }).
#[test]
fn admit_refuses_invalid_field_types_across_string_array_and_u64_settings() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let cases = [
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:namespace-number",
            RedbSettingKey::Namespace,
            serde_json::json!(123),
            ExpectedJsonValueKind::Text,
            JsonValueKind::Number,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:namespace-null",
            RedbSettingKey::Namespace,
            serde_json::Value::Null,
            ExpectedJsonValueKind::Text,
            JsonValueKind::Null,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:admitted-tables-string",
            RedbSettingKey::AdmittedTables,
            serde_json::json!("stage_leases_and_outcomes"),
            ExpectedJsonValueKind::TextArray,
            JsonValueKind::Text,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:admitted-tables-element-bool",
            RedbSettingKey::AdmittedTables,
            serde_json::json!([true]),
            ExpectedJsonValueKind::Text,
            JsonValueKind::Boolean,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:admitted-operations-object",
            RedbSettingKey::AdmittedOperations,
            serde_json::json!({}),
            ExpectedJsonValueKind::TextArray,
            JsonValueKind::Object,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:admitted-operations-element-array",
            RedbSettingKey::AdmittedOperations,
            serde_json::json!([[]]),
            ExpectedJsonValueKind::Text,
            JsonValueKind::Array,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:min-lease-negative",
            RedbSettingKey::MinLeaseDurationMillis,
            serde_json::json!(-1),
            ExpectedJsonValueKind::UnsignedInteger,
            JsonValueKind::Number,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:max-lease-float",
            RedbSettingKey::MaxLeaseDurationMillis,
            serde_json::json!(100.5),
            ExpectedJsonValueKind::UnsignedInteger,
            JsonValueKind::Number,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:min-retention-string",
            RedbSettingKey::MinRetentionDurationMillis,
            serde_json::json!("1000"),
            ExpectedJsonValueKind::UnsignedInteger,
            JsonValueKind::Text,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:max-retention-bool",
            RedbSettingKey::MaxRetentionDurationMillis,
            serde_json::json!(false),
            ExpectedJsonValueKind::UnsignedInteger,
            JsonValueKind::Boolean,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:default-lease-null",
            RedbSettingKey::DefaultLeaseDurationMillis,
            serde_json::Value::Null,
            ExpectedJsonValueKind::UnsignedInteger,
            JsonValueKind::Null,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:default-retention-array",
            RedbSettingKey::DefaultRetentionDurationMillis,
            serde_json::json!([86_400_000]),
            ExpectedJsonValueKind::UnsignedInteger,
            JsonValueKind::Array,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:call-deadline-object",
            RedbSettingKey::CallDeadlineMillis,
            serde_json::json!({ "ms": 5000 }),
            ExpectedJsonValueKind::UnsignedInteger,
            JsonValueKind::Object,
        ),
        (
            "BRANCH-ADMIT-INVALID-FIELD-TYPE:scan-batch-negative",
            RedbSettingKey::MaxScanBatchRecords,
            serde_json::json!(-10),
            ExpectedJsonValueKind::UnsignedInteger,
            JsonValueKind::Number,
        ),
    ];

    for (case_name, key, bad_value, expected_kind, actual_kind) in cases {
        let corrupted =
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                field_overrides: BTreeMap::from([(key.name().to_owned(), bad_value)]),
                ..Default::default()
            });

        // Act
        let result = admit_redb_idempotency_store_settings(&deps, params, corrupted);

        // Assert
        assert_eq!(
            result,
            Err(RedbSettingsAdmissionError::InvalidFieldType {
                key,
                expected_kind,
                actual_kind,
            }),
            "{case_name}"
        );
    }

    // Verify type validation precedes downstream domain admission (invalid namespace syntax + bad u64 type)
    let type_before_domain =
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            field_overrides: BTreeMap::from([
                (
                    RedbSettingKey::Namespace.name().to_owned(),
                    serde_json::json!("BAD..NAMESPACE"),
                ),
                (
                    RedbSettingKey::CallDeadlineMillis.name().to_owned(),
                    serde_json::json!("not_a_number"),
                ),
            ]),
            ..Default::default()
        });
    let type_before_domain_result =
        admit_redb_idempotency_store_settings(&deps, params, type_before_domain);
    assert_eq!(
        type_before_domain_result,
        Err(RedbSettingsAdmissionError::InvalidFieldType {
            key: RedbSettingKey::CallDeadlineMillis,
            expected_kind: ExpectedJsonValueKind::UnsignedInteger,
            actual_kind: JsonValueKind::Text,
        })
    );
} // admit_refuses_invalid_field_types_across_string_array_and_u64_settings

/// Covers: XA-03@v2, BRANCH-ADMIT-ARRAY-LENGTH-EXCEEDS-MAXIMUM@v2
/// Contract: admit_redb_idempotency_store_settings refuses oversized admitted_tables (> 2) and admitted_operations (> 8) arrays before element admission and emits secret-free warn events naming key.name() with zero duration fields.
/// Arrange: corrupted documents with 3 entries in admitted_tables (including non-string elements) and 9 entries in admitted_operations, and an armed telemetry_capture::capture guard targeting "adapter_idempotency_store_redb::settings".
/// Act: invoke admit_redb_idempotency_store_settings on each document under capture.
/// Assert: each returns exact Err(ArrayLengthExceedsMaximum { key, actual_entries, max_entries }) and emits a WARN event naming member_id="redb" and setting=key.name() without duration_millis.
#[test]
fn admit_refuses_oversized_capability_arrays_before_element_admission() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let oversized_tables =
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            field_overrides: BTreeMap::from([(
                RedbSettingKey::AdmittedTables.name().to_owned(),
                serde_json::json!([1, 2, 3]),
            )]),
            ..Default::default()
        });
    let oversized_operations =
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            field_overrides: BTreeMap::from([(
                RedbSettingKey::AdmittedOperations.name().to_owned(),
                serde_json::json!([
                    "acquire_stage_lease",
                    "resume_stage_by_key",
                    "renew_stage_lease",
                    "settle_stage_outcome",
                    "claim_single_use_outputs",
                    "checkpoint_saga_run",
                    "list_lapsed_records",
                    "purge_expired_records",
                    "acquire_stage_lease"
                ]),
            )]),
            ..Default::default()
        });
    let guard = arm(ArmCaptureParams {
        targets: vec!["adapter_idempotency_store_redb::settings".to_owned()],
        max_records: 8,
    });

    // Act
    let tables_result = admit_redb_idempotency_store_settings(&deps, params, oversized_tables);
    let ops_result = admit_redb_idempotency_store_settings(&deps, params, oversized_operations);
    let captured = guard.finish();

    // Assert
    assert_eq!(
        tables_result,
        Err(RedbSettingsAdmissionError::ArrayLengthExceedsMaximum {
            key: RedbSettingKey::AdmittedTables,
            actual_entries: 3,
            max_entries: MAX_ADMITTED_TABLES_ENTRIES,
        })
    );
    assert_eq!(
        ops_result,
        Err(RedbSettingsAdmissionError::ArrayLengthExceedsMaximum {
            key: RedbSettingKey::AdmittedOperations,
            actual_entries: 9,
            max_entries: MAX_ADMITTED_OPERATIONS_ENTRIES,
        })
    );
    assert_eq!(captured.events.len(), 2);
    for (event, expected_setting) in captured.events.iter().zip([
        RedbSettingKey::AdmittedTables.name(),
        RedbSettingKey::AdmittedOperations.name(),
    ]) {
        assert_eq!(event.level, tracing::Level::WARN);
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name())
        );
        assert_eq!(event.field("setting"), Some(expected_setting));
        assert!(event.field("duration_millis").is_none());
    }
} // admit_refuses_oversized_capability_arrays_before_element_admission

/// Covers: XA-03@v2, BRANCH-ADMIT-DUPLICATE-TABLE-OR-OPERATION
/// Contract: admit_redb_idempotency_store_settings detects repeated canonical spellings inside admitted_tables and admitted_operations via BTreeSet::insert.
/// Arrange: bounded JSON documents repeating StageLeasesAndOutcomes, SagaRuns, AcquireStageLease, and PurgeExpiredRecords.
/// Act: invoke admit_redb_idempotency_store_settings on each document.
/// Assert: each returns exact Err(DuplicateTableEntry { table_kind }) or Err(DuplicateOperationEntry { operation_kind }).
#[test]
fn admit_refuses_duplicate_table_and_operation_entries() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let dup_stage_table =
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            field_overrides: BTreeMap::from([(
                RedbSettingKey::AdmittedTables.name().to_owned(),
                serde_json::json!(["stage_leases_and_outcomes", "stage_leases_and_outcomes"]),
            )]),
            ..Default::default()
        });
    let dup_saga_table =
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            field_overrides: BTreeMap::from([(
                RedbSettingKey::AdmittedTables.name().to_owned(),
                serde_json::json!(["saga_runs", "saga_runs"]),
            )]),
            ..Default::default()
        });
    let dup_acquire_op =
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            field_overrides: BTreeMap::from([(
                RedbSettingKey::AdmittedOperations.name().to_owned(),
                serde_json::json!([
                    "acquire_stage_lease",
                    "renew_stage_lease",
                    "acquire_stage_lease"
                ]),
            )]),
            ..Default::default()
        });
    let dup_purge_op =
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            field_overrides: BTreeMap::from([(
                RedbSettingKey::AdmittedOperations.name().to_owned(),
                serde_json::json!(["purge_expired_records", "purge_expired_records"]),
            )]),
            ..Default::default()
        });

    // Act
    let r1 = admit_redb_idempotency_store_settings(&deps, params, dup_stage_table);
    let r2 = admit_redb_idempotency_store_settings(&deps, params, dup_saga_table);
    let r3 = admit_redb_idempotency_store_settings(&deps, params, dup_acquire_op);
    let r4 = admit_redb_idempotency_store_settings(&deps, params, dup_purge_op);

    // Assert
    assert_eq!(
        r1,
        Err(RedbSettingsAdmissionError::DuplicateTableEntry {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        })
    );
    assert_eq!(
        r2,
        Err(RedbSettingsAdmissionError::DuplicateTableEntry {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
        })
    );
    assert_eq!(
        r3,
        Err(RedbSettingsAdmissionError::DuplicateOperationEntry {
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
        })
    );
    assert_eq!(
        r4,
        Err(RedbSettingsAdmissionError::DuplicateOperationEntry {
            operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
        })
    );
} // admit_refuses_duplicate_table_and_operation_entries
