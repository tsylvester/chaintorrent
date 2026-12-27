//! Unit tests covering `admit_systemd_lifecycle_settings`, `admit_systemd_lifecycle_settings_bytes`, persisted regression replay, and `proptest` valid/malformed generators for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleDeclarationDomain, LifecycleDeclarationError, LifecycleLockScope,
    LifecyclePrivilegeScope, LifecycleRestartPolicy,
};
use proptest::prelude::ProptestConfig;
use proptest::test_runner::TestRunner;
use serde_json::{Value, json};

use super::{
    AdmitSystemdLifecycleSettingsBytesDeps, AdmitSystemdLifecycleSettingsBytesDepsOverrides,
    AdmitSystemdLifecycleSettingsBytesFn, AdmitSystemdLifecycleSettingsBytesParams,
    AdmitSystemdLifecycleSettingsBytesParamsOverrides, AdmitSystemdLifecycleSettingsDeps,
    AdmitSystemdLifecycleSettingsDepsOverrides, AdmitSystemdLifecycleSettingsFn,
    AdmitSystemdLifecycleSettingsParams, AdmitSystemdLifecycleSettingsParamsOverrides,
    DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS, DEFAULT_SYSTEMD_LOCK_ROOT_DIR,
    DEFAULT_SYSTEMD_RETRY_ATTEMPTS, DEFAULT_SYSTEMD_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_SYSTEMD_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS, DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR,
    DEFAULT_SYSTEMD_UNIT_NAMESPACE, MAX_SYSTEMD_SETTINGS_JSON_BYTES, SystemdLifecycleSettings,
    SystemdLifecycleSettingsDocumentCorruptions, SystemdLifecycleSettingsError,
    SystemdSettingsDomain, SystemdSettingsField, SystemdSettingsSchemaVersion,
    SystemdSettingsValueKind, admit_systemd_lifecycle_settings,
    admit_systemd_lifecycle_settings_bytes, arb_malformed_systemd_lifecycle_settings_bytes,
    arb_malformed_systemd_lifecycle_settings_json, arb_systemd_lifecycle_settings_params,
    build_admit_systemd_lifecycle_settings_bytes_deps,
    build_admit_systemd_lifecycle_settings_bytes_params,
    build_admit_systemd_lifecycle_settings_deps, build_admit_systemd_lifecycle_settings_params,
    build_valid_systemd_settings_json_profiles, invalidate_systemd_lifecycle_settings_document,
    mock_admit_systemd_lifecycle_settings, mock_admit_systemd_lifecycle_settings_bytes,
    persisted_systemd_lifecycle_settings_regression_cases,
    systemd_lifecycle_settings_params_to_json_value,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE
/// Contract: admit_systemd_lifecycle_settings fills fail-closed defaults when optional fields are omitted and matches the four-slot function-pointer aliases and Send + Sync + 'static bounds.
/// Arrange: minimal schema_version-only JSON, retry-enabled JSON omitting backoffs, and all valid JSON profiles.
/// Act: invoke admit_systemd_lifecycle_settings through function-pointer aliases across minimal, retry-enabled, and full profiles.
/// Assert: minimal JSON yields fail-closed defaults with zero retries, retry-enabled JSON fills default backoffs, and every profile admits cleanly.
#[test]
fn admit_fills_fail_closed_defaults_and_matches_fn_aliases() {
    // Arrange
    assert_send_sync_static::<SystemdLifecycleSettings>();
    assert_send_sync_static::<SystemdLifecycleSettingsError>();
    let admit_fn: AdmitSystemdLifecycleSettingsFn = admit_systemd_lifecycle_settings;
    let admit_bytes_fn: AdmitSystemdLifecycleSettingsBytesFn =
        admit_systemd_lifecycle_settings_bytes;
    let mock_fn: AdmitSystemdLifecycleSettingsFn = mock_admit_systemd_lifecycle_settings;
    let mock_bytes_fn: AdmitSystemdLifecycleSettingsBytesFn =
        mock_admit_systemd_lifecycle_settings_bytes;
    let deps = build_admit_systemd_lifecycle_settings_deps(
        AdmitSystemdLifecycleSettingsDepsOverrides::default(),
    );
    let params = build_admit_systemd_lifecycle_settings_params(
        AdmitSystemdLifecycleSettingsParamsOverrides::default(),
    );
    let bytes_deps = build_admit_systemd_lifecycle_settings_bytes_deps(
        AdmitSystemdLifecycleSettingsBytesDepsOverrides::default(),
    );
    let bytes_params = build_admit_systemd_lifecycle_settings_bytes_params(
        AdmitSystemdLifecycleSettingsBytesParamsOverrides::default(),
    );
    let minimal = json!({ "schema_version": "v1" });
    let with_retries = json!({ "schema_version": "v1", "max_retry_attempts": 2 });
    let profiles = build_valid_systemd_settings_json_profiles();

    // Act
    let minimal_res = admit_fn(&deps, params, &minimal);
    let retry_res = admit_fn(&deps, params, &with_retries);
    let bytes_res = admit_bytes_fn(&bytes_deps, bytes_params, br#"{"schema_version":"v1"}"#);
    let mock_res = mock_fn(&deps, params, &minimal);
    let mock_bytes_res = mock_bytes_fn(&bytes_deps, bytes_params, b"");

    // Assert
    let Ok(settings) = minimal_res else {
        panic!("expected minimal v1 settings to admit");
    };
    assert_eq!(settings.schema_version(), SystemdSettingsSchemaVersion::V1);
    assert_eq!(
        settings.unit_namespace().as_str(),
        DEFAULT_SYSTEMD_UNIT_NAMESPACE
    );
    assert_eq!(settings.lock_root_dir(), DEFAULT_SYSTEMD_LOCK_ROOT_DIR);
    assert_eq!(
        settings.unit_file_root_dir(),
        DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR
    );
    assert_eq!(
        settings.allowed_privilege_scopes(),
        &BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])
    );
    assert_eq!(
        settings.allowed_lock_scopes(),
        &BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])
    );
    assert_eq!(
        settings.default_restart_policy(),
        LifecycleRestartPolicy::OnFailure
    );
    assert_eq!(
        settings.lock_lease_ttl_millis(),
        DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS
    );
    assert_eq!(
        settings.supervisor_deadline_millis(),
        DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS
    );
    assert_eq!(
        settings.systemctl_shutdown_grace_millis(),
        DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS
    );
    assert_eq!(
        settings.max_retry_attempts(),
        DEFAULT_SYSTEMD_RETRY_ATTEMPTS
    );
    assert_eq!(settings.retry_base_backoff_millis(), None);
    assert_eq!(settings.retry_max_backoff_millis(), None);

    let Ok(retry_settings) = retry_res else {
        panic!("expected retry-enabled settings to admit with default backoffs");
    };
    assert_eq!(retry_settings.max_retry_attempts(), 2);
    assert_eq!(
        retry_settings.retry_base_backoff_millis(),
        Some(DEFAULT_SYSTEMD_RETRY_BASE_BACKOFF_MILLIS)
    );
    assert_eq!(
        retry_settings.retry_max_backoff_millis(),
        Some(DEFAULT_SYSTEMD_RETRY_MAX_BACKOFF_MILLIS)
    );
    assert_eq!(bytes_res, Ok(settings.clone()));
    assert_eq!(mock_res, Ok(settings.clone()));
    assert_eq!(mock_bytes_res, Ok(settings));
    for profile in &profiles {
        assert!(admit_fn(&deps, params, profile).is_ok());
    }
}

/// Covers: XA-01, BRANCH-ADMIT-ROOT-NOT-OBJECT, BRANCH-ADMIT-UNKNOWN-FIELD, BRANCH-ADMIT-MISSING-SCHEMA-VERSION, BRANCH-ADMIT-UNSUPPORTED-SCHEMA-VERSION
/// Contract: admit_systemd_lifecycle_settings refuses non-object roots, unknown keys, missing schema_version, and unsupported schema_version fail-closed.
/// Arrange: non-object JSON roots, extra-key object, empty object, and unsupported schema_version object.
/// Act: invoke admit_systemd_lifecycle_settings on each invalid JSON document.
/// Assert: each returns the exact typed SystemdLifecycleSettingsError variant.
#[test]
fn admit_refuses_non_object_root_unknown_field_and_schema_version_errors() {
    // Arrange
    let deps = AdmitSystemdLifecycleSettingsDeps {};
    let params = AdmitSystemdLifecycleSettingsParams {};
    let non_objects = [
        Value::Null,
        json!(false),
        json!(7),
        json!("v1"),
        json!(["v1"]),
    ];
    let extra_key = invalidate_systemd_lifecycle_settings_document(
        SystemdLifecycleSettingsDocumentCorruptions {
            insert_extra_entry: Some(("unrecognized_key".to_owned(), json!(true))),
            ..SystemdLifecycleSettingsDocumentCorruptions::default()
        },
    );
    let missing_schema = json!({});
    let unsupported_schema = json!({ "schema_version": "v2" });

    // Act
    let r_extra = admit_systemd_lifecycle_settings(&deps, params, &extra_key);
    let r_missing = admit_systemd_lifecycle_settings(&deps, params, &missing_schema);
    let r_unsupported = admit_systemd_lifecycle_settings(&deps, params, &unsupported_schema);

    // Assert
    for root in &non_objects {
        assert_eq!(
            admit_systemd_lifecycle_settings(&deps, params, root),
            Err(SystemdLifecycleSettingsError::RootMustBeJsonObject)
        );
    }
    assert_eq!(
        r_extra,
        Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
            domain: SystemdSettingsDomain::SettingField,
        })
    );
    assert_eq!(
        r_missing,
        Err(SystemdLifecycleSettingsError::MissingRequiredField {
            field: SystemdSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        r_unsupported,
        Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
            domain: SystemdSettingsDomain::SchemaVersion,
        })
    );
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-INVALID-FIELD-TYPE, BRANCH-ADMIT-INTEGER-OUT-OF-RANGE, BRANCH-ADMIT-DECLARATION-IDENTIFIER-REFUSAL, BRANCH-ADMIT-DUPLICATE-LIST-ENTRY
/// Contract: admit_systemd_lifecycle_settings refuses wrong JSON value kinds, negative/fractional/overflowing integers, unknown lifecycle-port identifiers, and duplicate list entries fail-closed.
/// Arrange: JSON documents carrying wrong field types, negative/fractional/u8-overflow numbers, unknown scope/restart-policy spellings, and duplicate scope arrays.
/// Act: invoke admit_systemd_lifecycle_settings on each invalid document.
/// Assert: each returns the exact typed SystemdLifecycleSettingsError variant.
#[test]
fn admit_refuses_type_integer_range_declaration_and_duplicate_errors() {
    // Arrange
    let deps = AdmitSystemdLifecycleSettingsDeps {};
    let params = AdmitSystemdLifecycleSettingsParams {};
    let bad_schema_type = json!({ "schema_version": 1 });
    let bad_ns_type = json!({ "schema_version": "v1", "unit_namespace": 42 });
    let bad_priv_non_array =
        json!({ "schema_version": "v1", "allowed_privilege_scopes": "user_persistent" });
    let bad_lock_elem_type = json!({ "schema_version": "v1", "allowed_lock_scopes": [1] });
    let bad_u64_type = json!({ "schema_version": "v1", "supervisor_deadline_millis": "10000" });
    let neg_u64 = json!({ "schema_version": "v1", "lock_lease_ttl_millis": -5 });
    let frac_u64 = json!({ "schema_version": "v1", "systemctl_shutdown_grace_millis": 500.5 });
    let overflow_u8 = json!({ "schema_version": "v1", "max_retry_attempts": 256 });
    let bad_priv_ident =
        json!({ "schema_version": "v1", "allowed_privilege_scopes": ["root_only"] });
    let bad_lock_ident = json!({ "schema_version": "v1", "allowed_lock_scopes": ["global_lock"] });
    let bad_restart_ident =
        json!({ "schema_version": "v1", "default_restart_policy": "sometimes" });
    let dup_priv = json!({ "schema_version": "v1", "allowed_privilege_scopes": ["user_persistent", "user_persistent"] });
    let dup_lock = json!({ "schema_version": "v1", "allowed_lock_scopes": ["machine_single_instance", "machine_single_instance"] });

    // Act
    let r_schema_type = admit_systemd_lifecycle_settings(&deps, params, &bad_schema_type);
    let r_ns_type = admit_systemd_lifecycle_settings(&deps, params, &bad_ns_type);
    let r_priv_non_arr = admit_systemd_lifecycle_settings(&deps, params, &bad_priv_non_array);
    let r_lock_elem = admit_systemd_lifecycle_settings(&deps, params, &bad_lock_elem_type);
    let r_u64_type = admit_systemd_lifecycle_settings(&deps, params, &bad_u64_type);
    let r_neg = admit_systemd_lifecycle_settings(&deps, params, &neg_u64);
    let r_frac = admit_systemd_lifecycle_settings(&deps, params, &frac_u64);
    let r_u8_ovf = admit_systemd_lifecycle_settings(&deps, params, &overflow_u8);
    let r_priv_id = admit_systemd_lifecycle_settings(&deps, params, &bad_priv_ident);
    let r_lock_id = admit_systemd_lifecycle_settings(&deps, params, &bad_lock_ident);
    let r_restart_id = admit_systemd_lifecycle_settings(&deps, params, &bad_restart_ident);
    let r_dup_priv = admit_systemd_lifecycle_settings(&deps, params, &dup_priv);
    let r_dup_lock = admit_systemd_lifecycle_settings(&deps, params, &dup_lock);

    // Assert
    assert_eq!(
        r_schema_type,
        Err(SystemdLifecycleSettingsError::InvalidFieldType {
            field: SystemdSettingsField::SchemaVersion,
            expected: SystemdSettingsValueKind::String,
        })
    );
    assert_eq!(
        r_ns_type,
        Err(SystemdLifecycleSettingsError::InvalidFieldType {
            field: SystemdSettingsField::UnitNamespace,
            expected: SystemdSettingsValueKind::String,
        })
    );
    assert_eq!(
        r_priv_non_arr,
        Err(SystemdLifecycleSettingsError::InvalidFieldType {
            field: SystemdSettingsField::AllowedPrivilegeScopes,
            expected: SystemdSettingsValueKind::StringArray,
        })
    );
    assert_eq!(
        r_lock_elem,
        Err(SystemdLifecycleSettingsError::InvalidFieldType {
            field: SystemdSettingsField::AllowedLockScopes,
            expected: SystemdSettingsValueKind::StringArray,
        })
    );
    assert_eq!(
        r_u64_type,
        Err(SystemdLifecycleSettingsError::InvalidFieldType {
            field: SystemdSettingsField::SupervisorDeadlineMillis,
            expected: SystemdSettingsValueKind::UnsignedInteger,
        })
    );
    assert_eq!(
        r_neg,
        Err(SystemdLifecycleSettingsError::IntegerOutOfTypeRange {
            field: SystemdSettingsField::LockLeaseTtlMillis,
        })
    );
    assert_eq!(
        r_frac,
        Err(SystemdLifecycleSettingsError::IntegerOutOfTypeRange {
            field: SystemdSettingsField::ShutdownGraceMillis,
        })
    );
    assert_eq!(
        r_u8_ovf,
        Err(SystemdLifecycleSettingsError::IntegerOutOfTypeRange {
            field: SystemdSettingsField::MaxRetryAttempts,
        })
    );
    assert_eq!(
        r_priv_id,
        Err(SystemdLifecycleSettingsError::Declaration(
            LifecycleDeclarationError::UnknownIdentifierName {
                domain: LifecycleDeclarationDomain::PrivilegeScope,
                unrecognized_name: "root_only".to_owned(),
            }
        ))
    );
    assert_eq!(
        r_lock_id,
        Err(SystemdLifecycleSettingsError::Declaration(
            LifecycleDeclarationError::UnknownIdentifierName {
                domain: LifecycleDeclarationDomain::LockScope,
                unrecognized_name: "global_lock".to_owned(),
            }
        ))
    );
    assert_eq!(
        r_restart_id,
        Err(SystemdLifecycleSettingsError::Declaration(
            LifecycleDeclarationError::UnknownIdentifierName {
                domain: LifecycleDeclarationDomain::RestartPolicy,
                unrecognized_name: "sometimes".to_owned(),
            }
        ))
    );
    assert_eq!(
        r_dup_priv,
        Err(SystemdLifecycleSettingsError::DuplicateListEntry {
            field: SystemdSettingsField::AllowedPrivilegeScopes,
        })
    );
    assert_eq!(
        r_dup_lock,
        Err(SystemdLifecycleSettingsError::DuplicateListEntry {
            field: SystemdSettingsField::AllowedLockScopes,
        })
    );
}

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-MALFORMED-JSON, BRANCH-ADMIT-BYTES-DELEGATED
/// Contract: admit_systemd_lifecycle_settings_bytes refuses empty buffers, oversized (> 16 KiB) buffers before parsing, and malformed JSON/UTF-8, and delegates valid bounded JSON slices.
/// Arrange: empty slice, 16_385-byte slice, invalid UTF-8 slice, truncated JSON slice, and exact 16_384-byte padded valid JSON slice.
/// Act: invoke admit_systemd_lifecycle_settings_bytes on each byte slice.
/// Assert: empty, oversized, and malformed slices return exact typed refusals while the 16_384-byte valid JSON admits.
#[test]
fn admit_bytes_enforces_pre_parse_ceiling_and_delegates_valid_json() {
    // Arrange
    let deps = AdmitSystemdLifecycleSettingsBytesDeps {};
    let params = AdmitSystemdLifecycleSettingsBytesParams {};
    let oversized = vec![b'{'; MAX_SYSTEMD_SETTINGS_JSON_BYTES + 1];
    let mut exact_max = br#"{"schema_version":"v1"}"#.to_vec();
    exact_max.resize(MAX_SYSTEMD_SETTINGS_JSON_BYTES, b' ');

    // Act
    let r_empty = admit_systemd_lifecycle_settings_bytes(&deps, params, b"");
    let r_oversized = admit_systemd_lifecycle_settings_bytes(&deps, params, &oversized);
    let r_bad_utf8 = admit_systemd_lifecycle_settings_bytes(&deps, params, &[0xff, 0xfe]);
    let r_bad_json = admit_systemd_lifecycle_settings_bytes(&deps, params, b"{");
    let r_exact_max = admit_systemd_lifecycle_settings_bytes(&deps, params, &exact_max);

    // Assert
    assert_eq!(
        r_empty,
        Err(SystemdLifecycleSettingsError::EmptySettingsDocument)
    );
    assert_eq!(
        r_oversized,
        Err(
            SystemdLifecycleSettingsError::SettingsDocumentExceedsMaximum {
                actual_bytes: MAX_SYSTEMD_SETTINGS_JSON_BYTES + 1,
                max_bytes: MAX_SYSTEMD_SETTINGS_JSON_BYTES,
            }
        )
    );
    assert_eq!(
        r_bad_utf8,
        Err(SystemdLifecycleSettingsError::MalformedJsonDocument)
    );
    assert_eq!(
        r_bad_json,
        Err(SystemdLifecycleSettingsError::MalformedJsonDocument)
    );
    assert!(r_exact_max.is_ok());
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-BYTES-DELEGATED, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE, BRANCH-TRY-NEW-VALID
/// Contract: Persisted minimal regression cases replay identically ahead of deterministic seeded proptest valid and malformed settings generation.
/// Arrange: persisted_systemd_lifecycle_settings_regression_cases() and deterministic proptest runners over valid and malformed generators.
/// Act: replay every persisted regression fixture, then run valid-params round-trip and malformed JSON/bytes strategies.
/// Assert: every regression case yields its exact expected error, every valid generated sample admits identically via try_new and bytes, and every malformed generated sample is refused with non-empty Display.
#[test]
fn persisted_regression_cases_and_proptest_generators_verify_fail_closed_admission() {
    // Arrange
    let deps = AdmitSystemdLifecycleSettingsDeps {};
    let params = AdmitSystemdLifecycleSettingsParams {};
    let bytes_deps = AdmitSystemdLifecycleSettingsBytesDeps {};
    let bytes_params = AdmitSystemdLifecycleSettingsBytesParams {};
    let regression_cases = persisted_systemd_lifecycle_settings_regression_cases();
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 64,
        ..ProptestConfig::default()
    });

    // Act
    for case in &regression_cases {
        let outcome =
            admit_systemd_lifecycle_settings_bytes(&bytes_deps, bytes_params, &case.raw_bytes);
        assert_eq!(
            outcome,
            Err(case.expected_error.clone()),
            "case {}",
            case.label
        );
    }
    let valid_res = runner.run(&arb_systemd_lifecycle_settings_params(), |ctor_params| {
        let json_doc = systemd_lifecycle_settings_params_to_json_value(&ctor_params);
        let raw_bytes = serde_json::to_vec(&json_doc).unwrap_or_default();
        let via_try_new = SystemdLifecycleSettings::try_new(ctor_params);
        let via_value = admit_systemd_lifecycle_settings(&deps, params, &json_doc);
        let via_bytes =
            admit_systemd_lifecycle_settings_bytes(&bytes_deps, bytes_params, &raw_bytes);
        proptest::prop_assert!(via_try_new.is_ok());
        proptest::prop_assert_eq!(&via_value, &via_try_new);
        proptest::prop_assert_eq!(&via_bytes, &via_try_new);
        Ok(())
    });
    let malformed_json_res = runner.run(
        &arb_malformed_systemd_lifecycle_settings_json(),
        |bad_doc| {
            let outcome = admit_systemd_lifecycle_settings(&deps, params, &bad_doc);
            proptest::prop_assert!(outcome.is_err());
            if let Err(err) = outcome {
                proptest::prop_assert!(!err.to_string().is_empty());
            }
            Ok(())
        },
    );
    let malformed_bytes_res = runner.run(
        &arb_malformed_systemd_lifecycle_settings_bytes(),
        |bad_bytes| {
            let outcome =
                admit_systemd_lifecycle_settings_bytes(&bytes_deps, bytes_params, &bad_bytes);
            proptest::prop_assert!(outcome.is_err());
            if let Err(err) = outcome {
                proptest::prop_assert!(!err.to_string().is_empty());
            }
            Ok(())
        },
    );

    // Assert
    assert!(valid_res.is_ok());
    assert!(malformed_json_res.is_ok());
    assert!(malformed_bytes_res.is_ok());
}
