//! Closed-set identifier, validated value-object, pre-parse ceiling, and structural admission unit tests for [`super`].

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use super::{
    MAX_LOCK_ROOT_BYTES, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_OBJECT_KEYS, MAX_TASK_FOLDER_PREFIX_BYTES,
    ScheduledTaskFolderPrefix, ScheduledTaskFolderPrefixConstructorParams,
    ScheduledTaskFolderPrefixConstructorParamsOverrides, ScheduledTaskLifecycleSettings,
    ScheduledTaskLockRoot, ScheduledTaskLockRootConstructorParams,
    ScheduledTaskLockRootConstructorParamsOverrides, ScheduledTaskSettingsAdmissionDepsOverrides,
    ScheduledTaskSettingsAdmissionFn, ScheduledTaskSettingsAdmissionParamsOverrides,
    ScheduledTaskSettingsDomain, ScheduledTaskSettingsError, ScheduledTaskSettingsField,
    ScheduledTaskSettingsSchemaVersion, TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
    admit_scheduled_task_settings, build_scheduled_task_folder_prefix_constructor_params,
    build_scheduled_task_lock_root_constructor_params,
    build_scheduled_task_settings_admission_deps, build_scheduled_task_settings_admission_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
// Contract: All three closed-set identifiers maintain strictly ascending Ord/wire_code order matching ALL, round-trip every name and wire code, and fail closed on unknown spellings and wire codes including 0_u8.
// Arrange: ScheduledTaskSettingsDomain::ALL, ScheduledTaskSettingsSchemaVersion::ALL, ScheduledTaskSettingsField::ALL.
// Act: collect reversed ALL into BTreeSet, round-trip name/wire_code via try_from_* and TryFrom, and probe unknown spellings and wire codes.
// Assert: BTreeSet order matches ALL, known admissions succeed, unknown names return UnknownIdentifierName, and unknown/zero codes return UnknownWireCode.
#[test]
fn closed_set_identifiers_order_spelling_and_wire_code_round_trip() {
    // Arrange
    assert_send_sync_static::<ScheduledTaskLifecycleSettings>();
    assert_send_sync_static::<ScheduledTaskSettingsError>();
    let domains = ScheduledTaskSettingsDomain::ALL;
    let versions = ScheduledTaskSettingsSchemaVersion::ALL;
    let fields = ScheduledTaskSettingsField::ALL;

    // Act
    let domain_set: Vec<_> = domains
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let version_set: Vec<_> = versions
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_set: Vec<_> = fields
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domain_set, domains);
    assert_eq!(version_set, versions);
    assert_eq!(field_set, fields);

    for (idx, item) in domains.iter().copied().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).unwrap_or(0);
        assert_eq!(item.wire_code(), expected_code);
        assert_eq!(
            ScheduledTaskSettingsDomain::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(ScheduledTaskSettingsDomain::try_from(item.name()), Ok(item));
        assert_eq!(
            ScheduledTaskSettingsDomain::try_from_wire_code(expected_code),
            Ok(item)
        );
        assert_eq!(
            ScheduledTaskSettingsDomain::try_from(expected_code),
            Ok(item)
        );
    }
    assert_eq!(
        ScheduledTaskSettingsDomain::try_from_name("DOMAIN"),
        Err(ScheduledTaskSettingsError::UnknownIdentifierName {
            domain: ScheduledTaskSettingsDomain::Domain,
            unrecognized_name: "DOMAIN".to_owned(),
        })
    );
    assert_eq!(
        ScheduledTaskSettingsDomain::try_from_wire_code(0),
        Err(ScheduledTaskSettingsError::UnknownWireCode {
            domain: ScheduledTaskSettingsDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        ScheduledTaskSettingsDomain::try_from_wire_code(99),
        Err(ScheduledTaskSettingsError::UnknownWireCode {
            domain: ScheduledTaskSettingsDomain::Domain,
            wire_code: 99,
        })
    );

    assert_eq!(ScheduledTaskSettingsSchemaVersion::V1.name(), "v1");
    assert_eq!(ScheduledTaskSettingsSchemaVersion::V1.wire_code(), 1);
    assert_eq!(
        ScheduledTaskSettingsSchemaVersion::try_from_name("v1"),
        Ok(ScheduledTaskSettingsSchemaVersion::V1)
    );
    assert_eq!(
        ScheduledTaskSettingsSchemaVersion::try_from("v1"),
        Ok(ScheduledTaskSettingsSchemaVersion::V1)
    );
    assert_eq!(
        ScheduledTaskSettingsSchemaVersion::try_from_wire_code(1),
        Ok(ScheduledTaskSettingsSchemaVersion::V1)
    );
    assert_eq!(
        ScheduledTaskSettingsSchemaVersion::try_from(1_u8),
        Ok(ScheduledTaskSettingsSchemaVersion::V1)
    );
    assert_eq!(
        ScheduledTaskSettingsSchemaVersion::try_from_name("v2"),
        Err(ScheduledTaskSettingsError::UnknownIdentifierName {
            domain: ScheduledTaskSettingsDomain::SchemaVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    assert_eq!(
        ScheduledTaskSettingsSchemaVersion::try_from_wire_code(0),
        Err(ScheduledTaskSettingsError::UnknownWireCode {
            domain: ScheduledTaskSettingsDomain::SchemaVersion,
            wire_code: 0,
        })
    );

    for (idx, field) in fields.iter().copied().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).unwrap_or(0);
        assert_eq!(field.wire_code(), expected_code);
        assert_eq!(
            ScheduledTaskSettingsField::try_from_name(field.name()),
            Ok(field)
        );
        assert_eq!(
            ScheduledTaskSettingsField::try_from(field.name()),
            Ok(field)
        );
        assert_eq!(
            ScheduledTaskSettingsField::try_from_wire_code(expected_code),
            Ok(field)
        );
        assert_eq!(
            ScheduledTaskSettingsField::try_from(expected_code),
            Ok(field)
        );
    }
    assert_eq!(
        ScheduledTaskSettingsField::try_from_name("host_platform"),
        Err(ScheduledTaskSettingsError::UnknownIdentifierName {
            domain: ScheduledTaskSettingsDomain::Field,
            unrecognized_name: "host_platform".to_owned(),
        })
    );
    assert_eq!(
        ScheduledTaskSettingsField::try_from_wire_code(0),
        Err(ScheduledTaskSettingsError::UnknownWireCode {
            domain: ScheduledTaskSettingsDomain::Field,
            wire_code: 0,
        })
    );
    assert_eq!(
        ScheduledTaskSettingsField::try_from_wire_code(9),
        Err(ScheduledTaskSettingsError::UnknownWireCode {
            domain: ScheduledTaskSettingsDomain::Field,
            wire_code: 9,
        })
    );
}

// Covers: XA-01, SI-06@v2, BRANCH-TASK-FOLDER-PREFIX-VALID-AND-PROJECTIONS, BRANCH-TASK-FOLDER-PREFIX-INVALID
// Contract: ScheduledTaskFolderPrefix accepts valid backslash-rooted ASCII prefixes in 2..=128 bytes and rejects empty, oversized, non-rooted, trailing-slash, double-slash, traversal, control, and disallowed-byte inputs.
// Arrange: valid boundary prefixes (2-byte, nested, 128-byte) and invalid prefix cases.
// Act: invoke ScheduledTaskFolderPrefix::try_new for each case.
// Assert: valid cases project identically via as_str/as_bytes/Display and invalid cases return InvalidTaskFolderPrefix with exact byte_length.
#[test]
fn task_folder_prefix_valid_and_invalid_cases() {
    // Arrange
    let max_valid = format!(
        "\\{}",
        "A".repeat(MAX_TASK_FOLDER_PREFIX_BYTES.saturating_sub(1))
    );
    let valid_cases = [
        "\\a",
        "\\ChainTorrent",
        "\\ChainTorrent\\Sub_1.0-a",
        max_valid.as_str(),
    ];
    let too_long = format!("\\{}", "A".repeat(MAX_TASK_FOLDER_PREFIX_BYTES));
    let invalid_cases = [
        "",
        "\\",
        "ChainTorrent",
        "\\ChainTorrent\\",
        "\\\\ChainTorrent",
        "\\ChainTorrent\\\\Sub",
        "\\ChainTorrent\\..",
        "\\ChainTorrent\\a..b",
        "\\Chain\tTorrent",
        "\\Chain Torrent",
        "\\Chain/Torrent",
        too_long.as_str(),
    ];

    // Act
    let valid_outcomes: Vec<_> = valid_cases
        .iter()
        .map(|candidate| {
            let params = build_scheduled_task_folder_prefix_constructor_params(
                ScheduledTaskFolderPrefixConstructorParamsOverrides {
                    prefix: Some((*candidate).to_owned()),
                },
            );
            (*candidate, ScheduledTaskFolderPrefix::try_new(params))
        })
        .collect();
    let invalid_outcomes: Vec<_> = invalid_cases
        .iter()
        .map(|candidate| {
            let outcome =
                ScheduledTaskFolderPrefix::try_new(ScheduledTaskFolderPrefixConstructorParams {
                    prefix: (*candidate).to_owned(),
                });
            (*candidate, outcome)
        })
        .collect();

    // Assert
    for (candidate, outcome) in valid_outcomes {
        assert!(outcome.is_ok());
        if let Ok(prefix) = outcome {
            assert_eq!(prefix.as_str(), candidate);
            assert_eq!(prefix.as_bytes(), candidate.as_bytes());
            assert_eq!(prefix.to_string(), candidate);
        }
    }

    for (candidate, outcome) in invalid_outcomes {
        assert_eq!(
            outcome,
            Err(ScheduledTaskSettingsError::InvalidTaskFolderPrefix {
                byte_length: candidate.len(),
            })
        );
    }
}

// Covers: XA-01, IC-03@v2, BRANCH-LOCK-ROOT-VALID-AND-PROJECTIONS, BRANCH-LOCK-ROOT-INVALID
// Contract: ScheduledTaskLockRoot accepts local Windows drive-rooted subdirectory paths in 4..=240 bytes and rejects bare drives, relative paths, UNC/device prefixes, forward slashes, traversal segments, control bytes, and Windows reserved characters.
// Arrange: valid boundary lock roots (4-byte, multi-segment, 240-byte) and invalid lock root cases.
// Act: invoke ScheduledTaskLockRoot::try_new for each case.
// Assert: valid paths project identically via as_str/as_bytes/Display and invalid paths return InvalidLockRoot with exact byte_length.
#[test]
fn lock_root_valid_and_invalid_cases() {
    // Arrange
    let max_valid = format!("C:\\{}", "L".repeat(MAX_LOCK_ROOT_BYTES.saturating_sub(3)));
    let valid_cases = [
        "C:\\a",
        "d:\\Users\\holder\\ChainTorrent\\locks",
        "C:\\Program Files\\ChainTorrent\\locks",
        max_valid.as_str(),
    ];
    let too_long = format!("C:\\{}", "L".repeat(MAX_LOCK_ROOT_BYTES));
    let invalid_cases = [
        "",
        "C:\\",
        "C:",
        "relative\\locks",
        "\\root\\locks",
        "\\\\server\\share\\locks",
        "\\\\?\\C:\\locks",
        "\\\\.\\C:\\locks",
        "1:\\locks",
        "C:/Users/locks",
        "C:\\Users\\locks\\",
        "C:\\Users\\\\locks",
        "C:\\Users\\.\\locks",
        "C:\\Users\\..\\locks",
        "C:\\Users\\loc\nks",
        "C:\\Users\\loc:ks",
        "C:\\Users\\loc*ks",
        "C:\\Users\\loc?ks",
        "C:\\Users\\loc\"ks",
        "C:\\Users\\loc<ks",
        "C:\\Users\\loc>ks",
        "C:\\Users\\loc|ks",
        too_long.as_str(),
    ];

    // Act
    let valid_outcomes: Vec<_> = valid_cases
        .iter()
        .map(|candidate| {
            let params = build_scheduled_task_lock_root_constructor_params(
                ScheduledTaskLockRootConstructorParamsOverrides {
                    root: Some((*candidate).to_owned()),
                },
            );
            (*candidate, ScheduledTaskLockRoot::try_new(params))
        })
        .collect();
    let invalid_outcomes: Vec<_> = invalid_cases
        .iter()
        .map(|candidate| {
            let outcome = ScheduledTaskLockRoot::try_new(ScheduledTaskLockRootConstructorParams {
                root: (*candidate).to_owned(),
            });
            (*candidate, outcome)
        })
        .collect();

    // Assert
    for (candidate, outcome) in valid_outcomes {
        assert!(outcome.is_ok());
        if let Ok(root) = outcome {
            assert_eq!(root.as_str(), candidate);
            assert_eq!(root.as_bytes(), candidate.as_bytes());
            assert_eq!(root.to_string(), candidate);
        }
    }

    for (candidate, outcome) in invalid_outcomes {
        assert_eq!(
            outcome,
            Err(ScheduledTaskSettingsError::InvalidLockRoot {
                byte_length: candidate.len(),
            })
        );
    }
}

// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-REFUSE-DOCUMENT-EXCEEDS-MAX-DEPTH, BRANCH-ADMIT-REFUSE-DOCUMENT-EXCEEDS-MAX-NODES, BRANCH-ADMIT-REFUSE-DOCUMENT-EXCEEDS-MAX-BYTES, BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-ADMIT-REFUSE-OBJECT-EXCEEDS-MAX-KEYS
// Contract: Pre-parse bounded traversal refuses documents exceeding depth 4, node count 64, serialized byte ceiling 4096, non-object roots, and objects exceeding 16 top-level keys before field validation.
// Arrange: fieldless deps/params and payloads breaching each structural ceiling.
// Act: call admit_scheduled_task_settings via ScheduledTaskSettingsAdmissionFn on each payload.
// Assert: each refusal equals its exact expected ScheduledTaskSettingsError variant and payload fields.
#[test]
fn admit_refuses_pre_parse_ceilings_and_non_object_roots() {
    // Arrange
    let admit_fn: ScheduledTaskSettingsAdmissionFn = admit_scheduled_task_settings;
    let deps = build_scheduled_task_settings_admission_deps(
        ScheduledTaskSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_scheduled_task_settings_admission_params(
        ScheduledTaskSettingsAdmissionParamsOverrides::default(),
    );
    let deep_payload = json!([[[[[]]]]]);
    let wide_payload = Value::Array(vec![json!(1); MAX_SETTINGS_JSON_NODES]);
    let huge_payload = json!({
        "schema_version": "v1",
        "lock_root": "a".repeat(MAX_SETTINGS_DOCUMENT_BYTES),
    });
    let mut too_many_keys = Map::new();
    for idx in 0..=MAX_SETTINGS_OBJECT_KEYS {
        too_many_keys.insert(format!("k{idx:02}"), json!(1));
    }

    // Act
    let deep_err = admit_fn(&deps, params, deep_payload);
    let wide_err = admit_fn(&deps, params, wide_payload);
    let huge_err = admit_fn(&deps, params, huge_payload);
    let null_err = admit_fn(&deps, params, Value::Null);
    let arr_err = admit_fn(&deps, params, json!([1, 2]));
    let keys_err = admit_fn(&deps, params, Value::Object(too_many_keys));

    // Assert
    assert_eq!(
        deep_err,
        Err(ScheduledTaskSettingsError::DocumentExceedsMaxDepth {
            actual_depth: MAX_SETTINGS_JSON_DEPTH.saturating_add(1),
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        wide_err,
        Err(ScheduledTaskSettingsError::DocumentExceedsMaxNodes {
            actual_nodes: MAX_SETTINGS_JSON_NODES.saturating_add(1),
            max_nodes: MAX_SETTINGS_JSON_NODES,
        })
    );
    assert_eq!(
        huge_err,
        Err(ScheduledTaskSettingsError::DocumentExceedsMaxBytes {
            actual_bytes: 4_130,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
    assert_eq!(null_err, Err(ScheduledTaskSettingsError::DocumentNotObject));
    assert_eq!(arr_err, Err(ScheduledTaskSettingsError::DocumentNotObject));
    assert_eq!(
        keys_err,
        Err(ScheduledTaskSettingsError::ObjectExceedsMaxKeys {
            actual_keys: MAX_SETTINGS_OBJECT_KEYS.saturating_add(1),
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        })
    );
}

// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-REFUSE-UNKNOWN-FIELD, BRANCH-ADMIT-REFUSE-MISSING-REQUIRED-FIELD, BRANCH-ADMIT-REFUSE-INVALID-FIELD-TYPE, BRANCH-ADMIT-REFUSE-UNSUPPORTED-SCHEMA-VERSION
// Contract: Schema validation rejects unknown keys in deterministic sorted order, missing required schema_version/lock_root, mismatched JSON field types, and unsupported schema versions.
// Arrange: deps/params and JSON objects triggering each key, required-field, type, and schema-version refusal.
// Act: invoke admit_scheduled_task_settings on each document.
// Assert: exact whole-error equality for UnknownField, MissingRequiredField, InvalidFieldType, and UnknownIdentifierName.
#[test]
fn admit_refuses_unknown_missing_mistyped_and_unsupported_schema_fields() {
    // Arrange
    let deps = build_scheduled_task_settings_admission_deps(
        ScheduledTaskSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_scheduled_task_settings_admission_params(
        ScheduledTaskSettingsAdmissionParamsOverrides::default(),
    );
    let unknown_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "z_unknown": 1,
        "host_platform": "linux",
    });
    let missing_schema = json!({ "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT });
    let missing_lock_root = json!({ "schema_version": "v1" });
    let bad_schema_version = json!({
        "schema_version": "v2",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
    });
    let mistyped_cases: [(Value, ScheduledTaskSettingsField); 8] = [
        (
            json!({ "schema_version": 1, "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT }),
            ScheduledTaskSettingsField::SchemaVersion,
        ),
        (
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "task_name": true }),
            ScheduledTaskSettingsField::TaskName,
        ),
        (
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "task_folder_prefix": 42 }),
            ScheduledTaskSettingsField::TaskFolderPrefix,
        ),
        (
            json!({ "schema_version": "v1", "lock_root": [] }),
            ScheduledTaskSettingsField::LockRoot,
        ),
        (
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "supervisor_deadline_millis": -5 }),
            ScheduledTaskSettingsField::SupervisorDeadlineMillis,
        ),
        (
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "max_retry_attempts": "0" }),
            ScheduledTaskSettingsField::MaxRetryAttempts,
        ),
        (
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "initial_retry_backoff_millis": 1.5 }),
            ScheduledTaskSettingsField::InitialRetryBackoffMillis,
        ),
        (
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "max_retry_backoff_millis": Value::Null }),
            ScheduledTaskSettingsField::MaxRetryBackoffMillis,
        ),
    ];

    // Act
    let unknown_res = admit_scheduled_task_settings(&deps, params, unknown_doc);
    let missing_schema_res = admit_scheduled_task_settings(&deps, params, missing_schema);
    let missing_lock_res = admit_scheduled_task_settings(&deps, params, missing_lock_root);
    let bad_schema_res = admit_scheduled_task_settings(&deps, params, bad_schema_version);

    // Assert
    assert_eq!(
        unknown_res,
        Err(ScheduledTaskSettingsError::UnknownField {
            field: "host_platform".to_owned(),
        })
    );
    assert_eq!(
        missing_schema_res,
        Err(ScheduledTaskSettingsError::MissingRequiredField {
            field: ScheduledTaskSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        missing_lock_res,
        Err(ScheduledTaskSettingsError::MissingRequiredField {
            field: ScheduledTaskSettingsField::LockRoot,
        })
    );
    assert_eq!(
        bad_schema_res,
        Err(ScheduledTaskSettingsError::UnknownIdentifierName {
            domain: ScheduledTaskSettingsDomain::SchemaVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    for (doc, field) in mistyped_cases {
        assert_eq!(
            admit_scheduled_task_settings(&deps, params, doc),
            Err(ScheduledTaskSettingsError::InvalidFieldType { field })
        );
    }
}
