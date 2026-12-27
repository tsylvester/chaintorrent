//! Persisted minimal regression fixtures replayed ahead of seeded generation in unit tests and the `settings` fuzz target (`XA-01`).

use lifecycle_port::declaration::{
    LifecycleDeclarationDomain, LifecycleDeclarationError, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};

use super::interface::{
    MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES, MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS, MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES,
    MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS, MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
    MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS, WindowsServiceLifecycleSettingsError,
    WindowsServiceLifecycleSettingsRegressionCase, WindowsServiceSettingsDomain,
    WindowsServiceSettingsField, WindowsServiceSettingsValueKind,
};
use super::mock::{
    WindowsServiceLifecycleSettingsRegressionCaseOverrides,
    build_windows_service_lifecycle_settings_regression_case,
};

/// Returns persisted minimal regression cases replayed ahead of seeded generation in unit tests and the `settings` fuzz target (`XA-01`).
#[must_use]
pub fn persisted_windows_service_lifecycle_settings_regression_cases()
-> Vec<WindowsServiceLifecycleSettingsRegressionCase> {
    let oversized_bytes = vec![b' '; MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES + 1];
    vec![
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides::default(),
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("document-exceeds-16kib-ceiling".to_owned()),
                raw_bytes: Some(oversized_bytes),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::SettingsDocumentExceedsMaximum {
                        actual_bytes: MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES + 1,
                        max_bytes: MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("malformed-json-syntax".to_owned()),
                raw_bytes: Some(b"{".to_vec()),
                expected_error: Some(WindowsServiceLifecycleSettingsError::MalformedJsonDocument),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("root-must-be-json-object".to_owned()),
                raw_bytes: Some(b"[]".to_vec()),
                expected_error: Some(WindowsServiceLifecycleSettingsError::RootMustBeJsonObject),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("unknown-field-key".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v1","extra_key":true}"#.to_vec()),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                        domain: WindowsServiceSettingsDomain::SettingField,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("missing-schema-version".to_owned()),
                raw_bytes: Some(b"{}".to_vec()),
                expected_error: Some(WindowsServiceLifecycleSettingsError::MissingRequiredField {
                    field: WindowsServiceSettingsField::SchemaVersion,
                }),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("unsupported-schema-version".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v2"}"#.to_vec()),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                        domain: WindowsServiceSettingsDomain::SchemaVersion,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("invalid-field-type-u64".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","lock_lease_ttl_millis":"30000"}"#.to_vec(),
                ),
                expected_error: Some(WindowsServiceLifecycleSettingsError::InvalidFieldType {
                    field: WindowsServiceSettingsField::LockLeaseTtlMillis,
                    expected: WindowsServiceSettingsValueKind::UnsignedInteger,
                }),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("integer-out-of-u8-range".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v1","max_retry_attempts":256}"#.to_vec()),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::IntegerOutOfTypeRange {
                        field: WindowsServiceSettingsField::MaxRetryAttempts,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("duplicate-lock-scope".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","allowed_lock_scopes":["machine_single_instance","machine_single_instance"]}"#
                        .to_vec(),
                ),
                expected_error: Some(WindowsServiceLifecycleSettingsError::DuplicateListEntry {
                    field: WindowsServiceSettingsField::AllowedLockScopes,
                }),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("declaration-unknown-restart-policy".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","default_restart_policy":"bogus"}"#.to_vec(),
                ),
                expected_error: Some(WindowsServiceLifecycleSettingsError::Declaration(
                    LifecycleDeclarationError::UnknownIdentifierName {
                        domain: LifecycleDeclarationDomain::RestartPolicy,
                        unrecognized_name: "bogus".to_owned(),
                    },
                )),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("service-name-prefix-exceeds-32-bytes".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","service_name_prefix":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::ServiceNamePrefixExceedsMaximum {
                        actual_bytes: 33,
                        max_bytes: MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("invalid-windows-lock-root-dos-device".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","lock_root_dir":"C:\\ProgramData\\CON.lock"}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::InvalidWindowsLockRootPath,
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("empty-allowed-lock-scopes".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v1","allowed_lock_scopes":[]}"#.to_vec()),
                expected_error: Some(WindowsServiceLifecycleSettingsError::EmptyAllowedLockScopes),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("lease-ttl-below-minimum".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","lock_lease_ttl_millis":999}"#.to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::LockLeaseTtlOutOfRange {
                        millis: 999,
                        min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
                        max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("supervisor-deadline-below-minimum".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","supervisor_deadline_millis":499}"#.to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::SupervisorDeadlineOutOfRange {
                        millis: 499,
                        min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
                        max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("shutdown-grace-above-max".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","scm_shutdown_grace_millis":60001}"#.to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::ShutdownGraceOutOfRange {
                        millis: 60_001,
                        min_millis: MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
                        max_millis: MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("shutdown-grace-exceeds-deadline".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","supervisor_deadline_millis":1000,"scm_shutdown_grace_millis":2000}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline {
                        grace_millis: 2_000,
                        deadline_millis: 1_000,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-attempts-above-max".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v1","max_retry_attempts":4}"#.to_vec()),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::RetryAttemptsOutOfRange {
                        attempts: 4,
                        max_attempts: MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("unexpected-backoff-without-retries".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","max_retry_attempts":0,"retry_base_backoff_millis":100}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries,
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-base-backoff-below-min".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","max_retry_attempts":1,"retry_base_backoff_millis":49,"retry_max_backoff_millis":500}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::RetryBaseBackoffOutOfRange {
                        millis: 49,
                        min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                        max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-max-backoff-above-max".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","max_retry_attempts":1,"retry_base_backoff_millis":100,"retry_max_backoff_millis":5001}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::RetryMaxBackoffOutOfRange {
                        millis: 5_001,
                        min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                        max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-max-precedes-base".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","max_retry_attempts":2,"retry_base_backoff_millis":500,"retry_max_backoff_millis":100}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::RetryMaxBackoffPrecedesBase {
                        base_millis: 500,
                        max_millis: 100,
                    },
                ),
            },
        ),
        build_windows_service_lifecycle_settings_regression_case(
            WindowsServiceLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-max-exceeds-deadline".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","supervisor_deadline_millis":1000,"scm_shutdown_grace_millis":500,"max_retry_attempts":1,"retry_base_backoff_millis":100,"retry_max_backoff_millis":2000}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    WindowsServiceLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline {
                        max_backoff_millis: 2_000,
                        deadline_millis: 1_000,
                    },
                ),
            },
        ),
    ]
}
