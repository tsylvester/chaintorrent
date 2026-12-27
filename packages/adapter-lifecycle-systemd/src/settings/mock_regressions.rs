//! Persisted minimal regression fixtures replayed ahead of seeded generation in unit tests and the `settings` fuzz target (`XA-01`).

use lifecycle_port::declaration::{
    LifecycleDeclarationDomain, LifecycleDeclarationError, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};

use super::interface::{
    MAX_SYSTEMD_RETRY_ATTEMPTS, MAX_SYSTEMD_RETRY_BACKOFF_MILLIS, MAX_SYSTEMD_SETTINGS_JSON_BYTES,
    MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS, MAX_SYSTEMD_UNIT_NAMESPACE_BYTES,
    MIN_SYSTEMD_RETRY_BACKOFF_MILLIS, MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    SystemdLifecycleSettingsError, SystemdLifecycleSettingsRegressionCase, SystemdSettingsDomain,
    SystemdSettingsField, SystemdSettingsValueKind,
};
use super::mock::{
    SystemdLifecycleSettingsRegressionCaseOverrides,
    build_systemd_lifecycle_settings_regression_case,
};

/// Returns persisted minimal regression cases replayed ahead of seeded generation in unit tests and the `settings` fuzz target (`XA-01`).
#[must_use]
pub fn persisted_systemd_lifecycle_settings_regression_cases()
-> Vec<SystemdLifecycleSettingsRegressionCase> {
    let oversized_bytes = vec![b' '; MAX_SYSTEMD_SETTINGS_JSON_BYTES + 1];
    vec![
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides::default(),
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("document-exceeds-16kib-ceiling".to_owned()),
                raw_bytes: Some(oversized_bytes),
                expected_error: Some(
                    SystemdLifecycleSettingsError::SettingsDocumentExceedsMaximum {
                        actual_bytes: MAX_SYSTEMD_SETTINGS_JSON_BYTES + 1,
                        max_bytes: MAX_SYSTEMD_SETTINGS_JSON_BYTES,
                    },
                ),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("malformed-json-syntax".to_owned()),
                raw_bytes: Some(b"{".to_vec()),
                expected_error: Some(SystemdLifecycleSettingsError::MalformedJsonDocument),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("root-must-be-json-object".to_owned()),
                raw_bytes: Some(b"[]".to_vec()),
                expected_error: Some(SystemdLifecycleSettingsError::RootMustBeJsonObject),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("unknown-field-key".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v1","extra_key":true}"#.to_vec()),
                expected_error: Some(SystemdLifecycleSettingsError::UnknownIdentifierName {
                    domain: SystemdSettingsDomain::SettingField,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("missing-schema-version".to_owned()),
                raw_bytes: Some(b"{}".to_vec()),
                expected_error: Some(SystemdLifecycleSettingsError::MissingRequiredField {
                    field: SystemdSettingsField::SchemaVersion,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("unsupported-schema-version".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v2"}"#.to_vec()),
                expected_error: Some(SystemdLifecycleSettingsError::UnknownIdentifierName {
                    domain: SystemdSettingsDomain::SchemaVersion,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("invalid-field-type-u64".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","lock_lease_ttl_millis":"30000"}"#.to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::InvalidFieldType {
                    field: SystemdSettingsField::LockLeaseTtlMillis,
                    expected: SystemdSettingsValueKind::UnsignedInteger,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("integer-out-of-u8-range".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v1","max_retry_attempts":256}"#.to_vec()),
                expected_error: Some(SystemdLifecycleSettingsError::IntegerOutOfTypeRange {
                    field: SystemdSettingsField::MaxRetryAttempts,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("duplicate-privilege-scope".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","allowed_privilege_scopes":["user_persistent","user_persistent"]}"#
                        .to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::DuplicateListEntry {
                    field: SystemdSettingsField::AllowedPrivilegeScopes,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("declaration-unknown-restart-policy".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","default_restart_policy":"bogus"}"#.to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::Declaration(
                    LifecycleDeclarationError::UnknownIdentifierName {
                        domain: LifecycleDeclarationDomain::RestartPolicy,
                        unrecognized_name: "bogus".to_owned(),
                    },
                )),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("unit-namespace-exceeds-32-bytes".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","unit_namespace":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#
                        .to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::UnitNamespaceExceedsMaximum {
                    actual_bytes: 33,
                    max_bytes: MAX_SYSTEMD_UNIT_NAMESPACE_BYTES,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("invalid-posix-lock-root-traversal".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","lock_root_dir":"/run/../etc"}"#.to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::InvalidPosixRootPath {
                    field: SystemdSettingsField::LockRootDir,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("coincident-root-paths".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","lock_root_dir":"/run/ct","unit_file_root_dir":"/run/ct"}"#
                        .to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::CoincidentRootPaths),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("empty-allowed-lock-scopes".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v1","allowed_lock_scopes":[]}"#.to_vec()),
                expected_error: Some(SystemdLifecycleSettingsError::EmptyAllowedSet {
                    field: SystemdSettingsField::AllowedLockScopes,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("lease-ttl-below-minimum".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","lock_lease_ttl_millis":999}"#.to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::LockLeaseTtlOutOfRange {
                    millis: 999,
                    min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
                    max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("supervisor-deadline-below-minimum".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","supervisor_deadline_millis":499}"#.to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::SupervisorDeadlineOutOfRange {
                    millis: 499,
                    min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
                    max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("shutdown-grace-above-max".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","systemctl_shutdown_grace_millis":60001}"#.to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::ShutdownGraceOutOfRange {
                    millis: 60_001,
                    min_millis: MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
                    max_millis: MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("shutdown-grace-exceeds-deadline".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","supervisor_deadline_millis":1000,"systemctl_shutdown_grace_millis":2000}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    SystemdLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline {
                        grace_millis: 2_000,
                        deadline_millis: 1_000,
                    },
                ),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-attempts-above-max".to_owned()),
                raw_bytes: Some(br#"{"schema_version":"v1","max_retry_attempts":4}"#.to_vec()),
                expected_error: Some(SystemdLifecycleSettingsError::RetryAttemptsOutOfRange {
                    attempts: 4,
                    max_attempts: MAX_SYSTEMD_RETRY_ATTEMPTS,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("unexpected-backoff-without-retries".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","max_retry_attempts":0,"retry_base_backoff_millis":100}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    SystemdLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries,
                ),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-base-backoff-below-min".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","max_retry_attempts":1,"retry_base_backoff_millis":49,"retry_max_backoff_millis":500}"#
                        .to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::RetryBaseBackoffOutOfRange {
                    millis: 49,
                    min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
                    max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-max-backoff-above-max".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","max_retry_attempts":1,"retry_base_backoff_millis":100,"retry_max_backoff_millis":5001}"#
                        .to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::RetryMaxBackoffOutOfRange {
                    millis: 5_001,
                    min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
                    max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-max-precedes-base".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","max_retry_attempts":2,"retry_base_backoff_millis":500,"retry_max_backoff_millis":100}"#
                        .to_vec(),
                ),
                expected_error: Some(SystemdLifecycleSettingsError::RetryMaxBackoffPrecedesBase {
                    base_millis: 500,
                    max_millis: 100,
                }),
            },
        ),
        build_systemd_lifecycle_settings_regression_case(
            SystemdLifecycleSettingsRegressionCaseOverrides {
                label: Some("retry-max-exceeds-deadline".to_owned()),
                raw_bytes: Some(
                    br#"{"schema_version":"v1","supervisor_deadline_millis":1000,"systemctl_shutdown_grace_millis":500,"max_retry_attempts":1,"retry_base_backoff_millis":100,"retry_max_backoff_millis":2000}"#
                        .to_vec(),
                ),
                expected_error: Some(
                    SystemdLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline {
                        max_backoff_millis: 2_000,
                        deadline_millis: 1_000,
                    },
                ),
            },
        ),
    ]
}
