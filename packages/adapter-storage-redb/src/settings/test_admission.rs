//! Unit tests proving all admission and refusal branches of [`super::admit_redb_storage_settings`].

use std::collections::BTreeSet;
use std::error::Error;

use storage_port::declaration::{
    StorageDeclarationDomain, StorageDeclarationError, StorageIdentifier, StorageRootIdentifier,
};

use super::admit_redb_storage_settings;
use super::interface::{
    AdmitRedbStorageSettingsFn, AdmitRedbStorageSettingsReturn,
    AdmitRedbStorageSettingsSuccessReturn, DEFAULT_REDB_CACHE_SIZE_BYTES,
    DEFAULT_REDB_CALL_DEADLINE_MILLIS, DatabasePathRefusalReason, MAX_DATABASE_PATH_BYTES,
    MAX_REDB_CACHE_SIZE_BYTES, MAX_REDB_CALL_DEADLINE_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES,
    MIN_REDB_CACHE_SIZE_BYTES, MIN_REDB_CALL_DEADLINE_MILLIS, RedbStorageSettingKey,
    RedbStorageSettings, RedbStorageSettingsError,
};
use super::mock::{
    AdmitRedbStorageSettingsDepsOverrides, AdmitRedbStorageSettingsParamsOverrides,
    AdmitRedbStorageSettingsSuccessReturnOverrides, RedbStorageSettingsOverrides,
    build_admit_redb_storage_settings_deps, build_admit_redb_storage_settings_params,
    build_admit_redb_storage_settings_success_return, build_redb_storage_settings,
    mock_admit_redb_storage_settings,
};

/// Covers: XA-01, XA-03@v2, ST-02, BRANCH-DOCUMENT-EXCEEDS-MAX-BYTES, BRANCH-NON-OBJECT-PAYLOAD, BRANCH-UNKNOWN-SETTING-KEY, BRANCH-MISSING-REQUIRED-SETTING
/// Contract: admit_redb_storage_settings enforces pre-parse MAX_SETTINGS_DOCUMENT_BYTES, refuses non-object JSON payloads, refuses unknown setting keys, and refuses missing required keys.
/// Arrange: deps, params, an oversized document, five non-object JSON values, an unknown-key object, and objects missing scoped_store_roots or database_path.
/// Act: invoke admit_redb_storage_settings on each document.
/// Assert: each document returns its exact typed RedbStorageSettingsError variant.
#[test]
fn admit_refuses_oversized_non_object_unknown_key_and_missing_required() {
    // Arrange
    let deps =
        build_admit_redb_storage_settings_deps(AdmitRedbStorageSettingsDepsOverrides::default());
    let params = build_admit_redb_storage_settings_params(
        AdmitRedbStorageSettingsParamsOverrides::default(),
    );
    let oversized_doc = serde_json::json!({
        "scoped_store_roots": ["job_store"],
        "database_path": "x".repeat(MAX_SETTINGS_DOCUMENT_BYTES),
    });
    let expected_oversized_bytes = serde_json::to_vec(&oversized_doc)
        .map(|bytes| bytes.len())
        .unwrap_or(0);
    let non_objects = [
        serde_json::Value::Null,
        serde_json::Value::Bool(false),
        serde_json::Value::Number(7_u64.into()),
        serde_json::Value::String("object".to_owned()),
        serde_json::json!(["job_store"]),
    ];
    let unknown_key_doc = serde_json::json!({
        "scoped_store_roots": ["job_store"],
        "database_path": "var/lib/storage.redb",
        "extra_key": 1,
    });
    let missing_roots_doc = serde_json::json!({
        "database_path": "var/lib/storage.redb",
    });
    let missing_path_doc = serde_json::json!({
        "scoped_store_roots": ["job_store"],
    });

    // Act
    let oversized_res = admit_redb_storage_settings(&deps, params, oversized_doc);
    let non_object_results: Vec<AdmitRedbStorageSettingsReturn> = non_objects
        .into_iter()
        .map(|payload| admit_redb_storage_settings(&deps, params, payload))
        .collect();
    let unknown_res = admit_redb_storage_settings(&deps, params, unknown_key_doc);
    let missing_roots_res = admit_redb_storage_settings(&deps, params, missing_roots_doc);
    let missing_path_res = admit_redb_storage_settings(&deps, params, missing_path_doc);

    // Assert
    assert!(expected_oversized_bytes > MAX_SETTINGS_DOCUMENT_BYTES);
    assert_eq!(
        oversized_res,
        Err(RedbStorageSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: expected_oversized_bytes,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
    for result in non_object_results {
        assert_eq!(result, Err(RedbStorageSettingsError::ExpectedJsonObject));
    }
    assert_eq!(
        unknown_res,
        Err(RedbStorageSettingsError::UnknownSettingKey {
            key: "extra_key".to_owned(),
        })
    );
    assert_eq!(
        missing_roots_res,
        Err(RedbStorageSettingsError::MissingRequiredSetting {
            key: RedbStorageSettingKey::ScopedStoreRoots,
        })
    );
    assert_eq!(
        missing_path_res,
        Err(RedbStorageSettingsError::MissingRequiredSetting {
            key: RedbStorageSettingKey::DatabasePath,
        })
    );
} // admit_refuses_oversized_non_object_unknown_key_and_missing_required

/// Covers: XA-01, ST-02, BRANCH-INVALID-SCOPED-STORE-ROOTS
/// Contract: admit_redb_storage_settings refuses non-array or non-string-element scoped_store_roots, empty arrays, arrays exceeding StorageRootIdentifier::ALL.len(), unrecognized spellings via StorageDeclarationError, and duplicate roots.
/// Arrange: deps, params, and one malformed document for each scoped_store_roots refusal arm.
/// Act: invoke admit_redb_storage_settings on each document and inspect Error::source() on StorageDeclaration.
/// Assert: every refusal matches its exact RedbStorageSettingsError variant and StorageDeclaration downcasts to StorageDeclarationError::UnknownIdentifierName.
#[test]
fn admit_refuses_invalid_scoped_store_roots_variants() {
    // Arrange
    let deps = build_admit_redb_storage_settings_deps(Default::default());
    let params = build_admit_redb_storage_settings_params(Default::default());
    let non_array = serde_json::json!({
        "scoped_store_roots": "job_store",
        "database_path": "var/lib/storage.redb",
    });
    let non_string_elem = serde_json::json!({
        "scoped_store_roots": ["job_store", 42],
        "database_path": "var/lib/storage.redb",
    });
    let empty_array = serde_json::json!({
        "scoped_store_roots": [],
        "database_path": "var/lib/storage.redb",
    });
    let over_max = serde_json::json!({
        "scoped_store_roots": [
            "configuration",
            "plaintext_cas",
            "owned_ciphertext",
            "job_store",
            "logs_and_metrics",
            "temporary",
            "job_store"
        ],
        "database_path": "var/lib/storage.redb",
    });
    let unrecognized = serde_json::json!({
        "scoped_store_roots": ["unknown_root"],
        "database_path": "var/lib/storage.redb",
    });
    let duplicate = serde_json::json!({
        "scoped_store_roots": ["job_store", "job_store"],
        "database_path": "var/lib/storage.redb",
    });

    // Act
    let res_non_array = admit_redb_storage_settings(&deps, params, non_array);
    let res_non_string = admit_redb_storage_settings(&deps, params, non_string_elem);
    let res_empty = admit_redb_storage_settings(&deps, params, empty_array);
    let res_over_max = admit_redb_storage_settings(&deps, params, over_max);
    let res_unrecognized = admit_redb_storage_settings(&deps, params, unrecognized);
    let res_duplicate = admit_redb_storage_settings(&deps, params, duplicate);

    // Assert
    assert_eq!(
        res_non_array,
        Err(RedbStorageSettingsError::InvalidSettingType {
            key: RedbStorageSettingKey::ScopedStoreRoots,
        })
    );
    assert_eq!(
        res_non_string,
        Err(RedbStorageSettingsError::InvalidSettingType {
            key: RedbStorageSettingKey::ScopedStoreRoots,
        })
    );
    assert_eq!(
        res_empty,
        Err(RedbStorageSettingsError::EmptyScopedStoreRoots)
    );
    assert_eq!(
        res_over_max,
        Err(RedbStorageSettingsError::ScopedStoreRootsExceedMaximum {
            actual_count: 7,
            max_count: StorageRootIdentifier::ALL.len(),
        })
    );
    let expected_decl = StorageDeclarationError::UnknownIdentifierName {
        domain: StorageDeclarationDomain::StoreRoot,
        unrecognized_name: "unknown_root".to_owned(),
    };
    assert_eq!(
        res_unrecognized,
        Err(RedbStorageSettingsError::StorageDeclaration(
            expected_decl.clone()
        ))
    );
    if let Err(err) = res_unrecognized {
        let downcast = err
            .source()
            .and_then(|source| source.downcast_ref::<StorageDeclarationError>());
        assert_eq!(downcast, Some(&expected_decl));
    }
    assert_eq!(
        res_duplicate,
        Err(RedbStorageSettingsError::DuplicateScopedStoreRoot {
            store_root: StorageRootIdentifier::JobStore,
        })
    );
} // admit_refuses_invalid_scoped_store_roots_variants

/// Covers: XA-01, ST-02, BRANCH-INVALID-DATABASE-PATH
/// Contract: admit_redb_storage_settings refuses non-string database_path and every syntactic refusal reason in DatabasePathRefusalReason::ALL without OS filesystem I/O.
/// Arrange: deps, params, non-string database_path, and cases covering Empty, ExceedsMaximumBytes, ContainsNulOrControlChar, ContainsParentTraversal, and EndsWithPathSeparator.
/// Act: invoke admit_redb_storage_settings on each document.
/// Assert: non-string returns InvalidSettingType(DatabasePath) and each invalid string returns InvalidDatabasePath with its exact DatabasePathRefusalReason.
#[test]
fn admit_refuses_invalid_database_path_types_and_syntactic_reasons() {
    // Arrange
    let deps = build_admit_redb_storage_settings_deps(Default::default());
    let params = build_admit_redb_storage_settings_params(Default::default());
    let non_string = serde_json::json!({
        "scoped_store_roots": ["job_store"],
        "database_path": 12345,
    });
    let oversized_path = "a".repeat(MAX_DATABASE_PATH_BYTES.saturating_add(1));
    let syntactic_cases = [
        ("", DatabasePathRefusalReason::Empty),
        (
            oversized_path.as_str(),
            DatabasePathRefusalReason::ExceedsMaximumBytes,
        ),
        (
            "var/lib/\0storage.redb",
            DatabasePathRefusalReason::ContainsNulOrControlChar,
        ),
        (
            "var/lib/\nstorage.redb",
            DatabasePathRefusalReason::ContainsNulOrControlChar,
        ),
        (
            "var/lib/\x7fstorage.redb",
            DatabasePathRefusalReason::ContainsNulOrControlChar,
        ),
        ("..", DatabasePathRefusalReason::ContainsParentTraversal),
        (
            "../storage.redb",
            DatabasePathRefusalReason::ContainsParentTraversal,
        ),
        (
            "var/../storage.redb",
            DatabasePathRefusalReason::ContainsParentTraversal,
        ),
        (
            "var\\..\\storage.redb",
            DatabasePathRefusalReason::ContainsParentTraversal,
        ),
        ("var/lib/", DatabasePathRefusalReason::EndsWithPathSeparator),
        (
            "var\\lib\\",
            DatabasePathRefusalReason::EndsWithPathSeparator,
        ),
    ];

    // Act
    let non_string_res = admit_redb_storage_settings(&deps, params, non_string);
    let syntactic_results: Vec<(
        &str,
        DatabasePathRefusalReason,
        AdmitRedbStorageSettingsReturn,
    )> = syntactic_cases
        .into_iter()
        .map(|(bad_path, expected_reason)| {
            let doc = serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": bad_path,
            });
            (
                bad_path,
                expected_reason,
                admit_redb_storage_settings(&deps, params, doc),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        non_string_res,
        Err(RedbStorageSettingsError::InvalidSettingType {
            key: RedbStorageSettingKey::DatabasePath,
        })
    );
    for (bad_path, expected_reason, result) in syntactic_results {
        assert_eq!(
            result,
            Err(RedbStorageSettingsError::InvalidDatabasePath {
                reason: expected_reason,
            }),
            "database_path={bad_path:?}"
        );
    }
} // admit_refuses_invalid_database_path_types_and_syntactic_reasons

/// Covers: XA-01, XA-03@v2, BRANCH-INVALID-CACHE-SIZE, BRANCH-INVALID-CALL-DEADLINE
/// Contract: admit_redb_storage_settings refuses wrong JSON types and below-min/above-max values on cache_size_bytes and call_deadline_millis.
/// Arrange: deps, params, and documents with invalid types and out-of-bounds values for both numeric settings.
/// Act: invoke admit_redb_storage_settings on each document.
/// Assert: wrong types return InvalidSettingType and out-of-bounds values return SettingOutOfBounds with exact actual, min, and max values.
#[test]
fn admit_refuses_invalid_cache_size_and_call_deadline() {
    // Arrange
    let deps = build_admit_redb_storage_settings_deps(Default::default());
    let params = build_admit_redb_storage_settings_params(Default::default());
    let bad_cache_types = [
        serde_json::json!(-1),
        serde_json::json!(1.5),
        serde_json::json!("16777216"),
        serde_json::json!(null),
    ];
    let bad_deadline_types = [
        serde_json::json!(-50),
        serde_json::json!(50.5),
        serde_json::json!("5000"),
        serde_json::json!(true),
    ];
    let out_of_bounds_caches = [
        MIN_REDB_CACHE_SIZE_BYTES.saturating_sub(1),
        MAX_REDB_CACHE_SIZE_BYTES.saturating_add(1),
    ];
    let out_of_bounds_deadlines = [
        MIN_REDB_CALL_DEADLINE_MILLIS.saturating_sub(1),
        MAX_REDB_CALL_DEADLINE_MILLIS.saturating_add(1),
    ];

    // Act
    let bad_cache_results: Vec<AdmitRedbStorageSettingsReturn> = bad_cache_types
        .into_iter()
        .map(|bad| {
            let doc = serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": "var/lib/storage.redb",
                "cache_size_bytes": bad,
            });
            admit_redb_storage_settings(&deps, params, doc)
        })
        .collect();
    let bad_deadline_results: Vec<AdmitRedbStorageSettingsReturn> = bad_deadline_types
        .into_iter()
        .map(|bad| {
            let doc = serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": "var/lib/storage.redb",
                "call_deadline_millis": bad,
            });
            admit_redb_storage_settings(&deps, params, doc)
        })
        .collect();
    let oob_cache_results: Vec<(u64, AdmitRedbStorageSettingsReturn)> = out_of_bounds_caches
        .into_iter()
        .map(|actual_value| {
            let doc = serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": "var/lib/storage.redb",
                "cache_size_bytes": actual_value,
            });
            (
                actual_value,
                admit_redb_storage_settings(&deps, params, doc),
            )
        })
        .collect();
    let oob_deadline_results: Vec<(u64, AdmitRedbStorageSettingsReturn)> = out_of_bounds_deadlines
        .into_iter()
        .map(|actual_value| {
            let doc = serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": "var/lib/storage.redb",
                "call_deadline_millis": actual_value,
            });
            (
                actual_value,
                admit_redb_storage_settings(&deps, params, doc),
            )
        })
        .collect();

    // Assert
    for result in bad_cache_results {
        assert_eq!(
            result,
            Err(RedbStorageSettingsError::InvalidSettingType {
                key: RedbStorageSettingKey::CacheSizeBytes,
            })
        );
    }
    for result in bad_deadline_results {
        assert_eq!(
            result,
            Err(RedbStorageSettingsError::InvalidSettingType {
                key: RedbStorageSettingKey::CallDeadlineMillis,
            })
        );
    }
    for (actual_value, result) in oob_cache_results {
        assert_eq!(
            result,
            Err(RedbStorageSettingsError::SettingOutOfBounds {
                key: RedbStorageSettingKey::CacheSizeBytes,
                actual_value,
                min_value: MIN_REDB_CACHE_SIZE_BYTES,
                max_value: MAX_REDB_CACHE_SIZE_BYTES,
            })
        );
    }
    for (actual_value, result) in oob_deadline_results {
        assert_eq!(
            result,
            Err(RedbStorageSettingsError::SettingOutOfBounds {
                key: RedbStorageSettingKey::CallDeadlineMillis,
                actual_value,
                min_value: MIN_REDB_CALL_DEADLINE_MILLIS,
                max_value: MAX_REDB_CALL_DEADLINE_MILLIS,
            })
        );
    }
} // admit_refuses_invalid_cache_size_and_call_deadline

/// Covers: XA-01, XA-03@v2, ST-02, BRANCH-ADMIT-VALID-WITH-DEFAULTS, BRANCH-ADMIT-VALID-EXPLICIT
/// Contract: admit_redb_storage_settings fills omitted optional bounds with shipped defaults, preserves explicit in-bounds values, binds member_id() to StorageIdentifier::Redb, and matches AdmitRedbStorageSettingsFn alongside test-support builders and mock.
/// Arrange: deps, params, documents omitting both/either optional field, an explicit boundary document, and test-support builders/mock.
/// Act: invoke admit_redb_storage_settings via AdmitRedbStorageSettingsFn, inspect every accessor, and exercise builders and mock_admit_redb_storage_settings.
/// Assert: admitted settings expose exact expected fields, member_id() == Redb, Ord ordering is consistent, and mock returns built defaults.
#[test]
fn admit_valid_with_defaults_explicit_values_and_test_support_surface() {
    // Arrange
    let admit_fn: AdmitRedbStorageSettingsFn = admit_redb_storage_settings;
    let mock_fn: AdmitRedbStorageSettingsFn = mock_admit_redb_storage_settings;
    let deps = build_admit_redb_storage_settings_deps(Default::default());
    let params = build_admit_redb_storage_settings_params(Default::default());

    let both_omitted = serde_json::json!({
        "scoped_store_roots": ["job_store", "configuration"],
        "database_path": "var/lib/chaintorrent/storage.redb",
    });
    let cache_only = serde_json::json!({
        "scoped_store_roots": ["plaintext_cas"],
        "database_path": "var/lib/cas.redb",
        "cache_size_bytes": MIN_REDB_CACHE_SIZE_BYTES,
    });
    let deadline_only = serde_json::json!({
        "scoped_store_roots": ["owned_ciphertext"],
        "database_path": "var/lib/ct.redb",
        "call_deadline_millis": MAX_REDB_CALL_DEADLINE_MILLIS,
    });
    let all_explicit = serde_json::json!({
        "scoped_store_roots": [
            "configuration",
            "plaintext_cas",
            "owned_ciphertext",
            "job_store",
            "logs_and_metrics",
            "temporary"
        ],
        "database_path": "data/v1..v2/all.redb",
        "cache_size_bytes": MAX_REDB_CACHE_SIZE_BYTES,
        "call_deadline_millis": MIN_REDB_CALL_DEADLINE_MILLIS,
    });

    // Act
    let res_both = admit_fn(&deps, params, both_omitted);
    let res_cache = admit_fn(&deps, params, cache_only);
    let res_deadline = admit_fn(&deps, params, deadline_only);
    let res_explicit = admit_fn(&deps, params, all_explicit);
    let built_default = build_redb_storage_settings(RedbStorageSettingsOverrides::default());
    let built_return = build_admit_redb_storage_settings_success_return(
        AdmitRedbStorageSettingsSuccessReturnOverrides::default(),
    );
    let mock_res = mock_fn(&deps, params, serde_json::Value::Null);

    // Assert
    assert_eq!(
        res_both,
        Ok(AdmitRedbStorageSettingsSuccessReturn {
            settings: built_default.clone(),
        })
    );
    assert_eq!(built_default.member_id(), StorageIdentifier::Redb);
    assert_eq!(
        built_default.scoped_store_roots(),
        &BTreeSet::from([
            StorageRootIdentifier::Configuration,
            StorageRootIdentifier::JobStore,
        ])
    );
    assert_eq!(
        built_default.database_path(),
        "var/lib/chaintorrent/storage.redb"
    );
    assert_eq!(
        built_default.cache_size_bytes(),
        DEFAULT_REDB_CACHE_SIZE_BYTES
    );
    assert_eq!(
        built_default.call_deadline_millis(),
        DEFAULT_REDB_CALL_DEADLINE_MILLIS
    );
    assert_eq!(mock_res, Ok(built_return));

    if let Ok(AdmitRedbStorageSettingsSuccessReturn { settings }) = res_cache {
        assert_eq!(settings.cache_size_bytes(), MIN_REDB_CACHE_SIZE_BYTES);
        assert_eq!(
            settings.call_deadline_millis(),
            DEFAULT_REDB_CALL_DEADLINE_MILLIS
        );
    } else {
        assert!(res_cache.is_ok());
    }

    if let Ok(AdmitRedbStorageSettingsSuccessReturn { settings }) = res_deadline {
        assert_eq!(settings.cache_size_bytes(), DEFAULT_REDB_CACHE_SIZE_BYTES);
        assert_eq!(
            settings.call_deadline_millis(),
            MAX_REDB_CALL_DEADLINE_MILLIS
        );
    } else {
        assert!(res_deadline.is_ok());
    }

    if let Ok(AdmitRedbStorageSettingsSuccessReturn { settings }) = res_explicit {
        assert_eq!(settings.member_id(), StorageIdentifier::Redb);
        assert_eq!(
            settings.scoped_store_roots().len(),
            StorageRootIdentifier::ALL.len()
        );
        assert_eq!(settings.database_path(), "data/v1..v2/all.redb");
        assert_eq!(settings.cache_size_bytes(), MAX_REDB_CACHE_SIZE_BYTES);
        assert_eq!(
            settings.call_deadline_millis(),
            MIN_REDB_CALL_DEADLINE_MILLIS
        );
    } else {
        assert!(res_explicit.is_ok());
    }

    let ordered_set: BTreeSet<RedbStorageSettings> = BTreeSet::from([
        build_redb_storage_settings(RedbStorageSettingsOverrides {
            call_deadline_millis: Some(5_001),
            ..Default::default()
        }),
        built_default,
    ]);
    assert_eq!(ordered_set.len(), 2);
} // admit_valid_with_defaults_explicit_values_and_test_support_surface
