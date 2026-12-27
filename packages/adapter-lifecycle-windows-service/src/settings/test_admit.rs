//! Unit tests covering JSON and raw-byte admission, persisted regressions, and `proptest` valid/malformed generators for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleDeclarationDomain, LifecycleDeclarationError, LifecycleLockScope,
    LifecycleRestartPolicy,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use serde_json::{Value, json};

use super::{
    AdmitWindowsServiceLifecycleSettingsBytesDepsOverrides,
    AdmitWindowsServiceLifecycleSettingsBytesFn,
    AdmitWindowsServiceLifecycleSettingsBytesParamsOverrides,
    AdmitWindowsServiceLifecycleSettingsDepsOverrides, AdmitWindowsServiceLifecycleSettingsFn,
    AdmitWindowsServiceLifecycleSettingsParamsOverrides, DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR,
    DEFAULT_WINDOWS_SERVICE_NAME_PREFIX, DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS, MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES,
    WindowsServiceLifecycleSettingsDocumentCorruptions, WindowsServiceLifecycleSettingsError,
    WindowsServiceSettingsDomain, WindowsServiceSettingsField, WindowsServiceSettingsValueKind,
    admit_windows_service_lifecycle_settings, admit_windows_service_lifecycle_settings_bytes,
    arb_malformed_windows_service_lifecycle_settings_bytes,
    arb_malformed_windows_service_lifecycle_settings_json,
    arb_windows_service_lifecycle_settings_params,
    build_admit_windows_service_lifecycle_settings_bytes_deps,
    build_admit_windows_service_lifecycle_settings_bytes_params,
    build_admit_windows_service_lifecycle_settings_deps,
    build_admit_windows_service_lifecycle_settings_params,
    build_valid_windows_service_settings_json_profiles,
    invalidate_windows_service_lifecycle_settings_document,
    mock_admit_windows_service_lifecycle_settings,
    mock_admit_windows_service_lifecycle_settings_bytes,
    persisted_windows_service_lifecycle_settings_regression_cases,
    windows_service_lifecycle_settings_params_to_json_value,
};

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE
/// Contract: admit_windows_service_lifecycle_settings fills exact fail-closed defaults on minimal v1 documents, backfills retry backoff defaults only when retries > 0, and admits all valid profiles.
/// Arrange: minimal v1 document, retries-only v1 document, and all valid JSON profiles from build_valid_windows_service_settings_json_profiles.
/// Act: invoke admit_windows_service_lifecycle_settings (typed via AdmitWindowsServiceLifecycleSettingsFn) on each document.
/// Assert: minimal document yields exact fail-closed defaults, retries-only document backfills 100/1000 ms backoff, and every profile admits.
#[test]
fn admit_json_fills_fail_closed_defaults_and_admits_all_valid_profiles() {
    // Arrange
    let admit_fn: AdmitWindowsServiceLifecycleSettingsFn = admit_windows_service_lifecycle_settings;
    let mock_fn: AdmitWindowsServiceLifecycleSettingsFn =
        mock_admit_windows_service_lifecycle_settings;
    let deps = build_admit_windows_service_lifecycle_settings_deps(
        AdmitWindowsServiceLifecycleSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_service_lifecycle_settings_params(
        AdmitWindowsServiceLifecycleSettingsParamsOverrides::default(),
    );
    let minimal = json!({ "schema_version": "v1" });
    let retries_only = json!({ "schema_version": "v1", "max_retry_attempts": 2 });
    let profiles = build_valid_windows_service_settings_json_profiles();

    // Act
    let minimal_res = admit_fn(&deps, params, &minimal);
    let retries_res = admit_fn(&deps, params, &retries_only);
    let mock_res = mock_fn(&deps, params, &minimal);
    let profile_results: Vec<_> = profiles
        .iter()
        .map(|doc| admit_fn(&deps, params, doc))
        .collect();

    // Assert
    let Ok(min_settings) = minimal_res else {
        panic!("expected minimal v1 document to admit");
    };
    assert_eq!(
        min_settings.service_name_prefix().as_str(),
        DEFAULT_WINDOWS_SERVICE_NAME_PREFIX
    );
    assert_eq!(
        min_settings.lock_root_dir(),
        DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR
    );
    assert_eq!(
        min_settings.allowed_lock_scopes(),
        &BTreeSet::from([LifecycleLockScope::MachineSingleInstance])
    );
    assert_eq!(
        min_settings.default_restart_policy(),
        LifecycleRestartPolicy::OnFailure
    );
    assert_eq!(min_settings.max_retry_attempts(), 0);
    assert_eq!(min_settings.retry_base_backoff_millis(), None);
    assert_eq!(min_settings.retry_max_backoff_millis(), None);
    assert_eq!(mock_res, Ok(min_settings));

    let Ok(retry_settings) = retries_res else {
        panic!("expected retries-only v1 document to admit with default backoffs");
    };
    assert_eq!(retry_settings.max_retry_attempts(), 2);
    assert_eq!(
        retry_settings.retry_base_backoff_millis(),
        Some(DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS)
    );
    assert_eq!(
        retry_settings.retry_max_backoff_millis(),
        Some(DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS)
    );
    assert!(!profile_results.is_empty());
    for res in profile_results {
        assert!(res.is_ok());
    }
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-ROOT-NOT-OBJECT, BRANCH-ADMIT-UNKNOWN-FIELD, BRANCH-ADMIT-MISSING-SCHEMA-VERSION, BRANCH-ADMIT-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-INVALID-FIELD-TYPE, BRANCH-ADMIT-INTEGER-OUT-OF-RANGE, BRANCH-ADMIT-DECLARATION-IDENTIFIER-REFUSAL, BRANCH-ADMIT-DUPLICATE-LIST-ENTRY
/// Contract: admit_windows_service_lifecycle_settings refuses non-object roots, unknown keys, missing/unsupported schema versions, type mismatches, integer width/sign overflows, invalid declaration spellings, and duplicate list entries fail-closed.
/// Arrange: corrupted JSON documents built via invalidate_windows_service_lifecycle_settings_document for every refusal class.
/// Act: invoke admit_windows_service_lifecycle_settings on each corrupted document.
/// Assert: every call returns the exact expected whole-error refusal.
#[test]
fn admit_json_refuses_every_structural_type_range_and_duplicate_violation() {
    // Arrange
    let deps = build_admit_windows_service_lifecycle_settings_deps(
        AdmitWindowsServiceLifecycleSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_service_lifecycle_settings_params(
        AdmitWindowsServiceLifecycleSettingsParamsOverrides::default(),
    );
    let cases: Vec<(Value, WindowsServiceLifecycleSettingsError)> = vec![
        (
            Value::Null,
            WindowsServiceLifecycleSettingsError::RootMustBeJsonObject,
        ),
        (
            json!([]),
            WindowsServiceLifecycleSettingsError::RootMustBeJsonObject,
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    insert_extra_entry: Some(("unknown_key".to_owned(), json!(1))),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                domain: WindowsServiceSettingsDomain::SettingField,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    remove_field: Some(WindowsServiceSettingsField::SchemaVersion),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::MissingRequiredField {
                field: WindowsServiceSettingsField::SchemaVersion,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((WindowsServiceSettingsField::SchemaVersion, json!(1))),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::InvalidFieldType {
                field: WindowsServiceSettingsField::SchemaVersion,
                expected: WindowsServiceSettingsValueKind::String,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((WindowsServiceSettingsField::SchemaVersion, json!("v9"))),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                domain: WindowsServiceSettingsDomain::SchemaVersion,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::ServiceNamePrefix,
                        json!(true),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::InvalidFieldType {
                field: WindowsServiceSettingsField::ServiceNamePrefix,
                expected: WindowsServiceSettingsValueKind::String,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::AllowedLockScopes,
                        json!("machine_single_instance"),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::InvalidFieldType {
                field: WindowsServiceSettingsField::AllowedLockScopes,
                expected: WindowsServiceSettingsValueKind::StringArray,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::AllowedLockScopes,
                        json!([42]),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::InvalidFieldType {
                field: WindowsServiceSettingsField::AllowedLockScopes,
                expected: WindowsServiceSettingsValueKind::StringArray,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::DefaultRestartPolicy,
                        json!(1),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::InvalidFieldType {
                field: WindowsServiceSettingsField::DefaultRestartPolicy,
                expected: WindowsServiceSettingsValueKind::String,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::LockLeaseTtlMillis,
                        json!("30000"),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::InvalidFieldType {
                field: WindowsServiceSettingsField::LockLeaseTtlMillis,
                expected: WindowsServiceSettingsValueKind::UnsignedInteger,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::SupervisorDeadlineMillis,
                        json!(-10),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::IntegerOutOfTypeRange {
                field: WindowsServiceSettingsField::SupervisorDeadlineMillis,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::ShutdownGraceMillis,
                        json!(1.5),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::IntegerOutOfTypeRange {
                field: WindowsServiceSettingsField::ShutdownGraceMillis,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::MaxRetryAttempts,
                        json!(256),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::IntegerOutOfTypeRange {
                field: WindowsServiceSettingsField::MaxRetryAttempts,
            },
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::AllowedLockScopes,
                        json!(["bogus_scope"]),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::Declaration(
                LifecycleDeclarationError::UnknownIdentifierName {
                    domain: LifecycleDeclarationDomain::LockScope,
                    unrecognized_name: "bogus_scope".to_owned(),
                },
            ),
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::DefaultRestartPolicy,
                        json!("bogus_policy"),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::Declaration(
                LifecycleDeclarationError::UnknownIdentifierName {
                    domain: LifecycleDeclarationDomain::RestartPolicy,
                    unrecognized_name: "bogus_policy".to_owned(),
                },
            ),
        ),
        (
            invalidate_windows_service_lifecycle_settings_document(
                WindowsServiceLifecycleSettingsDocumentCorruptions {
                    override_field: Some((
                        WindowsServiceSettingsField::AllowedLockScopes,
                        json!(["machine_single_instance", "machine_single_instance"]),
                    )),
                    ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
                },
            ),
            WindowsServiceLifecycleSettingsError::DuplicateListEntry {
                field: WindowsServiceSettingsField::AllowedLockScopes,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(doc, expected)| {
            (
                admit_windows_service_lifecycle_settings(&deps, params, doc),
                expected,
            )
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected.clone()));
    }
}

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-MALFORMED-JSON, BRANCH-ADMIT-BYTES-DELEGATED
/// Contract: admit_windows_service_lifecycle_settings_bytes refuses empty, oversized (> 16 KiB), and malformed JSON/UTF-8 slices ahead of semantic admission, and delegates bounded valid JSON slices.
/// Arrange: empty slice, 16_385-byte slice, invalid UTF-8 and truncated JSON slices, and a bounded valid JSON slice.
/// Act: invoke admit_windows_service_lifecycle_settings_bytes (typed via AdmitWindowsServiceLifecycleSettingsBytesFn) on each slice.
/// Assert: empty/oversized/malformed slices return exact typed refusals and valid bytes admit identically to JSON admission.
#[test]
fn admit_bytes_enforces_pre_parse_ceiling_and_delegates_valid_json() {
    // Arrange
    let admit_bytes_fn: AdmitWindowsServiceLifecycleSettingsBytesFn =
        admit_windows_service_lifecycle_settings_bytes;
    let mock_bytes_fn: AdmitWindowsServiceLifecycleSettingsBytesFn =
        mock_admit_windows_service_lifecycle_settings_bytes;
    let deps = build_admit_windows_service_lifecycle_settings_bytes_deps(
        AdmitWindowsServiceLifecycleSettingsBytesDepsOverrides::default(),
    );
    let params = build_admit_windows_service_lifecycle_settings_bytes_params(
        AdmitWindowsServiceLifecycleSettingsBytesParamsOverrides::default(),
    );
    let oversized = vec![b' '; MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES + 1];

    // Act
    let empty_res = admit_bytes_fn(&deps, params, b"");
    let oversized_res = admit_bytes_fn(&deps, params, &oversized);
    let malformed_json_res = admit_bytes_fn(&deps, params, b"{");
    let invalid_utf8_res = admit_bytes_fn(&deps, params, &[0xff, 0xfe, 0xfd]);
    let valid_res = admit_bytes_fn(&deps, params, br#"{"schema_version":"v1"}"#);
    let mock_res = mock_bytes_fn(&deps, params, b"");

    // Assert
    assert_eq!(
        empty_res,
        Err(WindowsServiceLifecycleSettingsError::EmptySettingsDocument)
    );
    assert_eq!(
        oversized_res,
        Err(
            WindowsServiceLifecycleSettingsError::SettingsDocumentExceedsMaximum {
                actual_bytes: MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES + 1,
                max_bytes: MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES,
            }
        )
    );
    assert_eq!(
        malformed_json_res,
        Err(WindowsServiceLifecycleSettingsError::MalformedJsonDocument)
    );
    assert_eq!(
        invalid_utf8_res,
        Err(WindowsServiceLifecycleSettingsError::MalformedJsonDocument)
    );
    assert!(valid_res.is_ok());
    assert_eq!(mock_res, valid_res);
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-BYTES-DELEGATED, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE
/// Contract: persisted regression fixtures replay to exact expected refusals ahead of deterministic seeded proptest valid and malformed generation.
/// Arrange: persisted_windows_service_lifecycle_settings_regression_cases and deterministic proptest runners over valid params, malformed JSON, and malformed bytes strategies.
/// Act: replay every regression fixture and sample deterministic valid/malformed proptest outputs through admit_windows_service_lifecycle_settings and admit_windows_service_lifecycle_settings_bytes.
/// Assert: every persisted regression matches its exact expected_error, every generated valid param admits via JSON, and every generated malformed JSON/byte sample fails closed with non-empty Display.
#[test]
fn persisted_regressions_and_seeded_proptest_generators_conform() {
    // Arrange
    let bytes_deps = build_admit_windows_service_lifecycle_settings_bytes_deps(
        AdmitWindowsServiceLifecycleSettingsBytesDepsOverrides::default(),
    );
    let bytes_params = build_admit_windows_service_lifecycle_settings_bytes_params(
        AdmitWindowsServiceLifecycleSettingsBytesParamsOverrides::default(),
    );
    let json_deps = build_admit_windows_service_lifecycle_settings_deps(
        AdmitWindowsServiceLifecycleSettingsDepsOverrides::default(),
    );
    let json_params = build_admit_windows_service_lifecycle_settings_params(
        AdmitWindowsServiceLifecycleSettingsParamsOverrides::default(),
    );
    let regressions = persisted_windows_service_lifecycle_settings_regression_cases();
    let valid_strat = arb_windows_service_lifecycle_settings_params();
    let malformed_json_strat = arb_malformed_windows_service_lifecycle_settings_json();
    let malformed_bytes_strat = arb_malformed_windows_service_lifecycle_settings_bytes();
    let mut runner = TestRunner::deterministic();

    // Act
    let regression_results: Vec<_> = regressions
        .into_iter()
        .map(|case| {
            let actual = admit_windows_service_lifecycle_settings_bytes(
                &bytes_deps,
                bytes_params,
                &case.raw_bytes,
            );
            (case.label, actual, case.expected_error)
        })
        .collect();

    let mut valid_results = Vec::with_capacity(32);
    for _ in 0..32 {
        let Ok(tree) = valid_strat.new_tree(&mut runner) else {
            panic!("valid strategy must produce sample");
        };
        let doc = windows_service_lifecycle_settings_params_to_json_value(&tree.current());
        valid_results.push(admit_windows_service_lifecycle_settings(
            &json_deps,
            json_params,
            &doc,
        ));
    }

    let mut malformed_json_results = Vec::with_capacity(32);
    for _ in 0..32 {
        let Ok(tree) = malformed_json_strat.new_tree(&mut runner) else {
            panic!("malformed json strategy must produce sample");
        };
        malformed_json_results.push(admit_windows_service_lifecycle_settings(
            &json_deps,
            json_params,
            &tree.current(),
        ));
    }

    let mut malformed_bytes_results = Vec::with_capacity(32);
    for _ in 0..32 {
        let Ok(tree) = malformed_bytes_strat.new_tree(&mut runner) else {
            panic!("malformed bytes strategy must produce sample");
        };
        malformed_bytes_results.push(admit_windows_service_lifecycle_settings_bytes(
            &bytes_deps,
            bytes_params,
            &tree.current(),
        ));
    }

    // Assert
    for (label, actual, expected_error) in regression_results {
        assert_eq!(actual, Err(expected_error), "case {label}");
    }
    for res in valid_results {
        assert!(res.is_ok());
    }
    for res in malformed_json_results {
        let Err(refusal) = res else {
            panic!("malformed json sample must fail closed");
        };
        assert!(!refusal.to_string().is_empty());
    }
    for res in malformed_bytes_results {
        let Err(refusal) = res else {
            panic!("malformed bytes sample must fail closed");
        };
        assert!(!refusal.to_string().is_empty());
    }
}
