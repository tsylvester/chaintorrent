//! Unit tests for settings admission, error formatting/source, regression replay, and seeded property strategies in [`super`].

use std::error::Error;

use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, LifecyclePrivilegeScopeAdmission,
};
use proptest::test_runner::{Config, TestRunner};
use serde_json::{Map, Value, json};

use super::{
    AdmitLaunchdSettingsBytesDepsOverrides, AdmitLaunchdSettingsBytesFn,
    AdmitLaunchdSettingsBytesParamsOverrides, AdmitLaunchdSettingsValueDepsOverrides,
    AdmitLaunchdSettingsValueFn, AdmitLaunchdSettingsValueParamsOverrides,
    DEFAULT_LAUNCHD_DOMAIN_TARGET, DEFAULT_LAUNCHD_LABEL_NAMESPACE,
    DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS, DEFAULT_LAUNCHD_LOCK_ROOT, DEFAULT_LAUNCHD_PLIST_ROOT,
    DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE, DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS, DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS,
    DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION, DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS,
    LAUNCHD_HOST_PLATFORM, LAUNCHD_MEMBER_IDENTIFIER, LAUNCHD_SETTINGS_REGRESSION_CASES,
    LaunchdDomainTarget, LaunchdLifecycleSettings, LaunchdLifecycleSettingsOverrides,
    LaunchdRetryBackoffMode, LaunchdSettingField, LaunchdSettingsDomain, LaunchdSettingsError,
    MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS, MAX_LAUNCHD_RETRY_BACKOFF_MILLIS,
    MAX_LAUNCHD_RETRY_MAX_ATTEMPTS, MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES,
    MAX_LAUNCHD_SETTINGS_JSON_DEPTH, MAX_LAUNCHD_SETTINGS_OBJECT_KEYS,
    MIN_LAUNCHD_RETRY_BACKOFF_MILLIS, MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS,
    ValidLaunchdSettingsJsonOverrides, admit_launchd_settings_bytes, admit_launchd_settings_value,
    arb_launchd_settings_json_bytes, arb_launchd_settings_json_value,
    arb_malformed_launchd_settings_json_bytes, arb_malformed_launchd_settings_json_value,
    build_admit_launchd_settings_bytes_deps, build_admit_launchd_settings_bytes_params,
    build_admit_launchd_settings_value_deps, build_admit_launchd_settings_value_params,
    build_launchd_lifecycle_settings, build_valid_launchd_settings_json_bytes,
    build_valid_launchd_settings_json_value,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-BYTES-DELEGATE-VALUE, BRANCH-VALUE-ADMIT-VALID
/// Contract: omitting optional fields materializes fail-closed defaults, disabled retry defaults attempts to 0, and explicit settings admit cleanly.
/// Arrange: empty JSON object, valid default JSON value, disabled-mode JSON object, and explicit full JSON bytes via four-slot *Fn aliases.
/// Act: invoke admit_launchd_settings_bytes and admit_launchd_settings_value through their typed function pointers.
/// Assert: defaults match declared constants and LaunchdLifecycleSettings projections match admitted values and fixed member/platform constants.
#[test]
fn admit_valid_defaults_disabled_mode_and_explicit_settings() {
    // Arrange
    assert_send_sync_static::<LaunchdLifecycleSettings>();
    assert_send_sync_static::<LaunchdSettingsError>();
    let bytes_fn: AdmitLaunchdSettingsBytesFn = admit_launchd_settings_bytes;
    let value_fn: AdmitLaunchdSettingsValueFn = admit_launchd_settings_value;
    let bytes_deps =
        build_admit_launchd_settings_bytes_deps(AdmitLaunchdSettingsBytesDepsOverrides::default());
    let bytes_params = build_admit_launchd_settings_bytes_params(
        AdmitLaunchdSettingsBytesParamsOverrides::default(),
    );
    let value_deps =
        build_admit_launchd_settings_value_deps(AdmitLaunchdSettingsValueDepsOverrides::default());
    let value_params = build_admit_launchd_settings_value_params(
        AdmitLaunchdSettingsValueParamsOverrides::default(),
    );
    let explicit_bytes =
        build_valid_launchd_settings_json_bytes(ValidLaunchdSettingsJsonOverrides {
            domain_target: Some(LaunchdDomainTarget::SystemDaemon.name().to_owned()),
            label_namespace: Some("com.example.daemon".to_owned()),
            plist_root: Some("/Library/LaunchDaemons".to_owned()),
            lock_root: Some("/var/run/example/locks".to_owned()),
            supervisor_deadline_millis: Some(20_000),
            lock_lease_ttl_millis: Some(60_000),
            retry_backoff_mode: Some(
                LaunchdRetryBackoffMode::BoundedExponential
                    .name()
                    .to_owned(),
            ),
            retry_max_attempts: Some(4),
            retry_initial_backoff_millis: Some(100),
            retry_max_backoff_millis: Some(2_000),
            ..ValidLaunchdSettingsJsonOverrides::default()
        });
    let default_json_val =
        build_valid_launchd_settings_json_value(ValidLaunchdSettingsJsonOverrides::default());

    // Act
    let defaults = bytes_fn(&bytes_deps, bytes_params, b"{}");
    let defaults_from_val = value_fn(&value_deps, value_params, default_json_val);
    let disabled = value_fn(
        &value_deps,
        value_params,
        json!({ "retry_backoff_mode": "disabled" }),
    );
    let explicit = bytes_fn(&bytes_deps, bytes_params, &explicit_bytes);

    // Assert
    let expected_defaults =
        build_launchd_lifecycle_settings(LaunchdLifecycleSettingsOverrides::default());
    assert_eq!(defaults, Ok(expected_defaults.clone()));
    assert_eq!(defaults_from_val, Ok(expected_defaults.clone()));
    assert_eq!(
        expected_defaults.member_identifier(),
        LAUNCHD_MEMBER_IDENTIFIER
    );
    assert_eq!(
        expected_defaults.member_identifier(),
        LifecycleIdentifier::Launchd
    );
    assert_eq!(expected_defaults.host_platform(), LAUNCHD_HOST_PLATFORM);
    assert_eq!(
        expected_defaults.host_platform(),
        LifecycleHostPlatform::MacOs
    );
    assert_eq!(
        expected_defaults.schema_version(),
        DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION
    );
    assert_eq!(
        expected_defaults.domain_target(),
        DEFAULT_LAUNCHD_DOMAIN_TARGET
    );
    assert_eq!(
        expected_defaults.privilege_scope_admission(),
        LifecyclePrivilegeScopeAdmission::UserPersistentOnly
    );
    assert_eq!(
        expected_defaults.label_namespace(),
        DEFAULT_LAUNCHD_LABEL_NAMESPACE
    );
    assert_eq!(expected_defaults.plist_root(), DEFAULT_LAUNCHD_PLIST_ROOT);
    assert_eq!(expected_defaults.lock_root(), DEFAULT_LAUNCHD_LOCK_ROOT);
    assert_eq!(
        expected_defaults.supervisor_deadline_millis(),
        DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS
    );
    assert_eq!(
        expected_defaults.lock_lease_ttl_millis(),
        DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS
    );
    assert_eq!(
        expected_defaults.retry_backoff_mode(),
        DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE
    );
    assert_eq!(
        expected_defaults.retry_max_attempts(),
        DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS
    );
    assert_eq!(
        expected_defaults.retry_initial_backoff_millis(),
        DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        expected_defaults.retry_max_backoff_millis(),
        DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS
    );
    assert_eq!(
        disabled,
        Ok(build_launchd_lifecycle_settings(
            LaunchdLifecycleSettingsOverrides {
                retry_backoff_mode: Some(LaunchdRetryBackoffMode::Disabled),
                retry_max_attempts: Some(0),
                ..LaunchdLifecycleSettingsOverrides::default()
            }
        ))
    );
    assert_eq!(
        explicit,
        Ok(build_launchd_lifecycle_settings(
            LaunchdLifecycleSettingsOverrides {
                domain_target: Some(LaunchdDomainTarget::SystemDaemon),
                label_namespace: Some("com.example.daemon".to_owned()),
                plist_root: Some("/Library/LaunchDaemons".to_owned()),
                lock_root: Some("/var/run/example/locks".to_owned()),
                supervisor_deadline_millis: Some(20_000),
                lock_lease_ttl_millis: Some(60_000),
                retry_backoff_mode: Some(LaunchdRetryBackoffMode::BoundedExponential),
                retry_max_attempts: Some(4),
                retry_initial_backoff_millis: Some(100),
                retry_max_backoff_millis: Some(2_000),
                ..LaunchdLifecycleSettingsOverrides::default()
            }
        ))
    );
}

/// Covers: XA-01, BRANCH-BYTES-EXCEEDS-MAX, BRANCH-BYTES-MALFORMED-JSON, BRANCH-VALUE-EXCEEDS-MAX-DEPTH, BRANCH-VALUE-EXCEEDS-MAX-BYTES, BRANCH-VALUE-ROOT-NOT-OBJECT, BRANCH-VALUE-EXCEEDS-MAX-KEYS, BRANCH-VALUE-UNKNOWN-SETTING-KEY, BRANCH-VALUE-INVALID-FIELD-TYPE, BRANCH-VALUE-UNKNOWN-ENUM-SPELLING
/// Contract: pre-parse byte ceilings, JSON syntax, depth, serialized byte ceiling, root object, key cardinality, closed keys, field types, and enum spellings fail closed with exact typed errors.
/// Arrange: malformed byte slices and JSON values exercising each structural and schema refusal branch.
/// Act: invoke admit_launchd_settings_bytes and admit_launchd_settings_value.
/// Assert: every call returns the exact expected LaunchdSettingsError variant with non-empty secret-free Display and Error::source() == None.
#[test]
fn refuse_pre_parse_structural_schema_and_type_violations() {
    // Arrange
    let b_deps =
        build_admit_launchd_settings_bytes_deps(AdmitLaunchdSettingsBytesDepsOverrides::default());
    let b_params = build_admit_launchd_settings_bytes_params(
        AdmitLaunchdSettingsBytesParamsOverrides::default(),
    );
    let v_deps =
        build_admit_launchd_settings_value_deps(AdmitLaunchdSettingsValueDepsOverrides::default());
    let v_params = build_admit_launchd_settings_value_params(
        AdmitLaunchdSettingsValueParamsOverrides::default(),
    );
    let oversized_bytes = vec![b' '; MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES.saturating_add(1)];
    let oversized_val = json!({
        "label_namespace": "a".repeat(MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES.saturating_add(16)),
    });
    let mut too_many_keys_map = Map::new();
    for idx in 0..MAX_LAUNCHD_SETTINGS_OBJECT_KEYS.saturating_add(1) {
        too_many_keys_map.insert(format!("k{idx}"), Value::from(1));
    }

    // Act
    let r_bytes_max = admit_launchd_settings_bytes(&b_deps, b_params, &oversized_bytes);
    let r_malformed = admit_launchd_settings_bytes(&b_deps, b_params, b"{bad json");
    let r_depth = admit_launchd_settings_value(&v_deps, v_params, json!({"a":{"b":{"c":{"d":1}}}}));
    let r_val_bytes = admit_launchd_settings_value(&v_deps, v_params, oversized_val);
    let r_root = admit_launchd_settings_value(&v_deps, v_params, json!(["not", "object"]));
    let r_keys = admit_launchd_settings_value(&v_deps, v_params, Value::Object(too_many_keys_map));
    let r_unknown_key =
        admit_launchd_settings_value(&v_deps, v_params, json!({"secret_token_key": "x"}));
    let r_bad_type = admit_launchd_settings_value(
        &v_deps,
        v_params,
        json!({"supervisor_deadline_millis": "15000"}),
    );
    let r_bad_enum = admit_launchd_settings_value(
        &v_deps,
        v_params,
        json!({"domain_target": "super_secret_target"}),
    );

    // Assert
    assert_eq!(
        r_bytes_max,
        Err(LaunchdSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES.saturating_add(1),
            max_bytes: MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES,
        })
    );
    assert_eq!(
        r_malformed,
        Err(LaunchdSettingsError::MalformedJsonDocument)
    );
    assert_eq!(
        r_depth,
        Err(LaunchdSettingsError::DocumentExceedsMaximumDepth {
            actual_depth: MAX_LAUNCHD_SETTINGS_JSON_DEPTH.saturating_add(1),
            max_depth: MAX_LAUNCHD_SETTINGS_JSON_DEPTH,
        })
    );
    assert!(matches!(
        r_val_bytes,
        Err(LaunchdSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes,
            max_bytes: MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES,
        }) if actual_bytes > MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES
    ));
    assert_eq!(r_root, Err(LaunchdSettingsError::RootDocumentNotObject));
    assert_eq!(
        r_keys,
        Err(LaunchdSettingsError::DocumentExceedsMaximumKeys {
            actual_keys: MAX_LAUNCHD_SETTINGS_OBJECT_KEYS.saturating_add(1),
            max_keys: MAX_LAUNCHD_SETTINGS_OBJECT_KEYS,
        })
    );
    assert_eq!(
        r_unknown_key,
        Err(LaunchdSettingsError::UnknownSettingKey {
            key: "secret_token_key".to_owned(),
        })
    );
    assert_eq!(
        r_bad_type,
        Err(LaunchdSettingsError::InvalidFieldType {
            field: LaunchdSettingField::SupervisorDeadlineMillis,
        })
    );
    assert_eq!(
        r_bad_enum,
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::DomainTarget,
            unrecognized_name: "super_secret_target".to_owned(),
        })
    );
    if let Err(err) = r_unknown_key {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("secret_token_key"));
        assert!(err.source().is_none());
    }
    if let Err(err) = r_bad_enum {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("super_secret_target"));
        assert!(err.source().is_none());
    }
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-VALUE-INVALID-LABEL-NAMESPACE, BRANCH-VALUE-INVALID-PLIST-ROOT, BRANCH-VALUE-INVALID-LOCK-ROOT, BRANCH-VALUE-COINCIDING-ROOTS, BRANCH-VALUE-DEADLINE-OUT-OF-BOUNDS, BRANCH-VALUE-LEASE-TTL-OUT-OF-BOUNDS, BRANCH-VALUE-RETRY-ATTEMPTS-OUT-OF-BOUNDS, BRANCH-VALUE-INCONSISTENT-RETRY-MODE, BRANCH-VALUE-RETRY-BACKOFF-OUT-OF-BOUNDS, BRANCH-VALUE-INVERTED-RETRY-BACKOFF, BRANCH-VALUE-BACKOFF-EXCEEDS-DEADLINE
/// Contract: label namespace, plist/lock roots, root non-coincidence, deadline, lease TTL, retry attempts, retry mode coherence, and backoff ordering/deadline invariants fail closed with exact errors.
/// Arrange: JSON values violating each domain and cross-field invariant individually.
/// Act: invoke admit_launchd_settings_value on each payload.
/// Assert: every call returns the exact expected LaunchdSettingsError with non-empty Display and Error::source() == None.
#[test]
fn refuse_domain_value_and_cross_field_violations() {
    // Arrange
    let deps =
        build_admit_launchd_settings_value_deps(AdmitLaunchdSettingsValueDepsOverrides::default());
    let params = build_admit_launchd_settings_value_params(
        AdmitLaunchdSettingsValueParamsOverrides::default(),
    );

    // Act
    let r_ns = admit_launchd_settings_value(&deps, params, json!({"label_namespace": "org..bad"}));
    let r_plist = admit_launchd_settings_value(
        &deps,
        params,
        json!({"plist_root": "/Library/LaunchAgents/"}),
    );
    let r_lock =
        admit_launchd_settings_value(&deps, params, json!({"lock_root": "/var/run/../locks"}));
    let r_coincide_eq = admit_launchd_settings_value(
        &deps,
        params,
        json!({"plist_root": "/var/run/ct", "lock_root": "/var/run/ct"}),
    );
    let r_coincide_nest = admit_launchd_settings_value(
        &deps,
        params,
        json!({"plist_root": "/var/run/ct", "lock_root": "/var/run/ct/locks"}),
    );
    let r_deadline = admit_launchd_settings_value(
        &deps,
        params,
        json!({"supervisor_deadline_millis": MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS.saturating_sub(1)}),
    );
    let r_lease = admit_launchd_settings_value(
        &deps,
        params,
        json!({"lock_lease_ttl_millis": MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS.saturating_add(1)}),
    );
    let r_attempts = admit_launchd_settings_value(
        &deps,
        params,
        json!({"retry_max_attempts": u64::from(MAX_LAUNCHD_RETRY_MAX_ATTEMPTS).saturating_add(1)}),
    );
    let r_inconsistent_disabled = admit_launchd_settings_value(
        &deps,
        params,
        json!({"retry_backoff_mode": "disabled", "retry_max_attempts": 1}),
    );
    let r_inconsistent_exp = admit_launchd_settings_value(
        &deps,
        params,
        json!({"retry_backoff_mode": "bounded_exponential", "retry_max_attempts": 0}),
    );
    let r_backoff_init = admit_launchd_settings_value(
        &deps,
        params,
        json!({"retry_initial_backoff_millis": MIN_LAUNCHD_RETRY_BACKOFF_MILLIS.saturating_sub(1)}),
    );
    let r_backoff_max = admit_launchd_settings_value(
        &deps,
        params,
        json!({"retry_max_backoff_millis": MAX_LAUNCHD_RETRY_BACKOFF_MILLIS.saturating_add(1)}),
    );
    let r_inverted = admit_launchd_settings_value(
        &deps,
        params,
        json!({"retry_initial_backoff_millis": 4_000, "retry_max_backoff_millis": 1_000}),
    );
    let r_exceeds_deadline = admit_launchd_settings_value(
        &deps,
        params,
        json!({
            "supervisor_deadline_millis": 1_000,
            "retry_initial_backoff_millis": 100,
            "retry_max_backoff_millis": 2_000,
        }),
    );

    // Assert
    let expected = [
        (
            r_ns,
            LaunchdSettingsError::InvalidLabelNamespace { byte_length: 8 },
        ),
        (
            r_plist,
            LaunchdSettingsError::InvalidPlistRoot { byte_length: 22 },
        ),
        (
            r_lock,
            LaunchdSettingsError::InvalidLockRoot { byte_length: 17 },
        ),
        (
            r_coincide_eq,
            LaunchdSettingsError::CoincidingPlistAndLockRoots,
        ),
        (
            r_coincide_nest,
            LaunchdSettingsError::CoincidingPlistAndLockRoots,
        ),
        (
            r_deadline,
            LaunchdSettingsError::SupervisorDeadlineOutOfBounds {
                supervisor_deadline_millis: 499,
            },
        ),
        (
            r_lease,
            LaunchdSettingsError::LockLeaseTtlOutOfBounds {
                lock_lease_ttl_millis: MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS.saturating_add(1),
            },
        ),
        (
            r_attempts,
            LaunchdSettingsError::RetryMaxAttemptsOutOfBounds {
                retry_max_attempts: 9,
            },
        ),
        (
            r_inconsistent_disabled,
            LaunchdSettingsError::InconsistentRetryModeAndAttempts {
                mode: LaunchdRetryBackoffMode::Disabled,
                retry_max_attempts: 1,
            },
        ),
        (
            r_inconsistent_exp,
            LaunchdSettingsError::InconsistentRetryModeAndAttempts {
                mode: LaunchdRetryBackoffMode::BoundedExponential,
                retry_max_attempts: 0,
            },
        ),
        (
            r_backoff_init,
            LaunchdSettingsError::RetryBackoffOutOfBounds {
                field: LaunchdSettingField::RetryInitialBackoffMillis,
                backoff_millis: 49,
            },
        ),
        (
            r_backoff_max,
            LaunchdSettingsError::RetryBackoffOutOfBounds {
                field: LaunchdSettingField::RetryMaxBackoffMillis,
                backoff_millis: MAX_LAUNCHD_RETRY_BACKOFF_MILLIS.saturating_add(1),
            },
        ),
        (
            r_inverted,
            LaunchdSettingsError::InvertedRetryBackoffBounds {
                initial_backoff_millis: 4_000,
                max_backoff_millis: 1_000,
            },
        ),
        (
            r_exceeds_deadline,
            LaunchdSettingsError::RetryBackoffExceedsSupervisorDeadline {
                max_backoff_millis: 2_000,
                supervisor_deadline_millis: 1_000,
            },
        ),
    ];
    for (actual, exp) in expected {
        assert_eq!(actual, Err(exp.clone()));
        assert!(!exp.to_string().is_empty());
        assert!(exp.source().is_none());
        let dyn_err: &dyn Error = &exp;
        assert!(dyn_err.source().is_none());
    }
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-BYTES-DELEGATE-VALUE, BRANCH-VALUE-ADMIT-VALID
/// Contract: persisted regression fixtures fail closed, valid proptest strategies always admit, and malformed proptest strategies always fail closed.
/// Arrange: LAUNCHD_SETTINGS_REGRESSION_CASES and deterministic proptest runners over valid and malformed value/byte strategies.
/// Act: replay all regression fixtures and run 64 cases per proptest strategy.
/// Assert: every regression fixture and malformed sample returns Err with non-empty Display; every valid sample returns Ok.
#[test]
fn replay_regression_fixtures_and_seeded_proptest_strategies() {
    // Arrange
    let b_deps =
        build_admit_launchd_settings_bytes_deps(AdmitLaunchdSettingsBytesDepsOverrides::default());
    let b_params = build_admit_launchd_settings_bytes_params(
        AdmitLaunchdSettingsBytesParamsOverrides::default(),
    );
    let v_deps =
        build_admit_launchd_settings_value_deps(AdmitLaunchdSettingsValueDepsOverrides::default());
    let v_params = build_admit_launchd_settings_value_params(
        AdmitLaunchdSettingsValueParamsOverrides::default(),
    );
    let mut runner = TestRunner::new(Config {
        cases: 64,
        ..Config::default()
    });

    // Act
    let regression_results: Vec<_> = LAUNCHD_SETTINGS_REGRESSION_CASES
        .iter()
        .map(|case| {
            (
                case.name,
                admit_launchd_settings_bytes(&b_deps, b_params, case.raw_bytes),
            )
        })
        .collect();
    let valid_val_res = runner.run(&arb_launchd_settings_json_value(), |val| {
        let admitted = admit_launchd_settings_value(&v_deps, v_params, val);
        assert!(admitted.is_ok());
        Ok(())
    });
    let valid_bytes_res = runner.run(&arb_launchd_settings_json_bytes(), |bytes| {
        let admitted = admit_launchd_settings_bytes(&b_deps, b_params, &bytes);
        assert!(admitted.is_ok());
        Ok(())
    });
    let malformed_val_res = runner.run(&arb_malformed_launchd_settings_json_value(), |val| {
        let refused = admit_launchd_settings_value(&v_deps, v_params, val);
        assert!(refused.is_err());
        Ok(())
    });
    let malformed_bytes_res = runner.run(&arb_malformed_launchd_settings_json_bytes(), |bytes| {
        let refused = admit_launchd_settings_bytes(&b_deps, b_params, &bytes);
        assert!(refused.is_err());
        Ok(())
    });

    // Assert
    for (name, res) in regression_results {
        assert!(res.is_err(), "regression case {name} must fail closed");
        if let Err(err) = res {
            assert!(!err.to_string().is_empty());
            assert!(err.source().is_none());
        }
    }
    assert!(valid_val_res.is_ok());
    assert!(valid_bytes_res.is_ok());
    assert!(malformed_val_res.is_ok());
    assert!(malformed_bytes_res.is_ok());
}
