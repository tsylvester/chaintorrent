//! Unit tests covering `SystemdLifecycleSettings::try_new` and read-only accessors for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope,
    LifecyclePrivilegeScope, LifecycleRestartPolicy, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};

use super::{
    DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS, DEFAULT_SYSTEMD_LOCK_ROOT_DIR,
    DEFAULT_SYSTEMD_RETRY_ATTEMPTS, DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS, DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR,
    DEFAULT_SYSTEMD_UNIT_NAMESPACE, MAX_SYSTEMD_POSIX_ROOT_BYTES, MAX_SYSTEMD_RETRY_ATTEMPTS,
    MAX_SYSTEMD_RETRY_BACKOFF_MILLIS, MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    MAX_SYSTEMD_UNIT_NAMESPACE_BYTES, MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
    MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS, SYSTEMD_FORBID_SHELL_UNIT_EXECUTION,
    SYSTEMD_LIFECYCLE_HOST_PLATFORM, SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER,
    SYSTEMD_REQUIRE_NO_NEW_PRIVILEGES, SYSTEMD_REQUIRE_PRIVATE_TMP, SystemdLifecycleSettings,
    SystemdLifecycleSettingsConstructorParamsOverrides, SystemdLifecycleSettingsError,
    SystemdSettingsField, SystemdSettingsSchemaVersion,
    build_systemd_lifecycle_settings_constructor_params,
};

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-TRY-NEW-VALID
/// Contract: SystemdLifecycleSettings::try_new admits valid constructor params and exposes exact read-only accessors plus fixed Linux systemd constants.
/// Arrange: default constructor params with zero retries and bounded-retry constructor params.
/// Act: construct both settings values via SystemdLifecycleSettings::try_new.
/// Assert: every accessor returns the exact admitted value and fixed member/platform/isolation invariants.
#[test]
fn try_new_admits_valid_params_and_projects_all_accessors() {
    // Arrange
    let zero_retry_params = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides::default(),
    );
    let bounded_retry_params = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(MAX_SYSTEMD_RETRY_ATTEMPTS),
            retry_base_backoff_millis: Some(Some(MIN_SYSTEMD_RETRY_BACKOFF_MILLIS)),
            retry_max_backoff_millis: Some(Some(MAX_SYSTEMD_RETRY_BACKOFF_MILLIS)),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let zero_retry = SystemdLifecycleSettings::try_new(zero_retry_params);
    let bounded_retry = SystemdLifecycleSettings::try_new(bounded_retry_params);

    // Assert
    let Ok(settings) = zero_retry else {
        panic!("expected valid zero-retry settings");
    };
    assert_eq!(settings.member_id(), LifecycleIdentifier::Systemd);
    assert_eq!(settings.member_id(), SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER);
    assert_eq!(settings.host_platform(), LifecycleHostPlatform::Linux);
    assert_eq!(settings.host_platform(), SYSTEMD_LIFECYCLE_HOST_PLATFORM);
    assert_eq!(settings.require_private_tmp(), SYSTEMD_REQUIRE_PRIVATE_TMP);
    assert!(settings.require_private_tmp());
    assert_eq!(
        settings.require_no_new_privileges(),
        SYSTEMD_REQUIRE_NO_NEW_PRIVILEGES
    );
    assert!(settings.require_no_new_privileges());
    assert_eq!(
        settings.forbid_shell_unit_execution(),
        SYSTEMD_FORBID_SHELL_UNIT_EXECUTION
    );
    assert!(settings.forbid_shell_unit_execution());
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

    let Ok(retry_settings) = bounded_retry else {
        panic!("expected valid bounded-retry settings");
    };
    assert_eq!(
        retry_settings.max_retry_attempts(),
        MAX_SYSTEMD_RETRY_ATTEMPTS
    );
    assert_eq!(
        retry_settings.retry_base_backoff_millis(),
        Some(MIN_SYSTEMD_RETRY_BACKOFF_MILLIS)
    );
    assert_eq!(
        retry_settings.retry_max_backoff_millis(),
        Some(MAX_SYSTEMD_RETRY_BACKOFF_MILLIS)
    );
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-TRY-NEW-DECLARATION-REFUSAL, BRANCH-TRY-NEW-UNIT-NAMESPACE-TOO-LONG, BRANCH-TRY-NEW-INVALID-POSIX-ROOT-PATH, BRANCH-TRY-NEW-COINCIDENT-ROOT-PATHS, BRANCH-TRY-NEW-EMPTY-ALLOWED-SET
/// Contract: try_new refuses invalid unit names, namespaces exceeding 32 bytes, non-canonical POSIX root paths, coincident root paths, and empty scope sets in deterministic order.
/// Arrange: constructor params violating each namespace, root-path, coincidence, and allowed-set invariant.
/// Act: invoke SystemdLifecycleSettings::try_new on each invalid parameter set.
/// Assert: each call returns the exact typed SystemdLifecycleSettingsError variant.
#[test]
fn try_new_refuses_namespace_path_coincident_and_empty_set_violations() {
    // Arrange
    let bad_decl_params = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            unit_namespace: Some("bad..ns".to_owned()),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let too_long_ns_params = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            unit_namespace: Some("a".repeat(MAX_SYSTEMD_UNIT_NAMESPACE_BYTES + 1)),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let bad_lock_paths = [
        "/".to_owned(),
        "relative/path".to_owned(),
        "/run/trailing/".to_owned(),
        "/run//double".to_owned(),
        "/run/../escape".to_owned(),
        "/run/bad space".to_owned(),
        "/run/bad\0nul".to_owned(),
        format!("/{}", "a".repeat(MAX_SYSTEMD_POSIX_ROOT_BYTES)),
    ];
    let bad_unit_root_params = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            unit_file_root_dir: Some("/etc/systemd/".to_owned()),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let coincident_params = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            lock_root_dir: Some("/run/shared".to_owned()),
            unit_file_root_dir: Some("/run/shared".to_owned()),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let empty_priv_params = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            allowed_privilege_scopes: Some(BTreeSet::new()),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let empty_lock_params = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            allowed_lock_scopes: Some(BTreeSet::new()),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let decl_res = SystemdLifecycleSettings::try_new(bad_decl_params);
    let too_long_res = SystemdLifecycleSettings::try_new(too_long_ns_params);
    let unit_root_res = SystemdLifecycleSettings::try_new(bad_unit_root_params);
    let coincident_res = SystemdLifecycleSettings::try_new(coincident_params);
    let empty_priv_res = SystemdLifecycleSettings::try_new(empty_priv_params);
    let empty_lock_res = SystemdLifecycleSettings::try_new(empty_lock_params);

    // Assert
    assert_eq!(
        decl_res,
        Err(SystemdLifecycleSettingsError::Declaration(
            LifecycleDeclarationError::InvalidUnitName { byte_length: 7 }
        ))
    );
    assert_eq!(
        too_long_res,
        Err(SystemdLifecycleSettingsError::UnitNamespaceExceedsMaximum {
            actual_bytes: MAX_SYSTEMD_UNIT_NAMESPACE_BYTES + 1,
            max_bytes: MAX_SYSTEMD_UNIT_NAMESPACE_BYTES,
        })
    );
    for bad_path in bad_lock_paths {
        let params = build_systemd_lifecycle_settings_constructor_params(
            SystemdLifecycleSettingsConstructorParamsOverrides {
                lock_root_dir: Some(bad_path),
                ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
            },
        );
        assert_eq!(
            SystemdLifecycleSettings::try_new(params),
            Err(SystemdLifecycleSettingsError::InvalidPosixRootPath {
                field: SystemdSettingsField::LockRootDir,
            })
        );
    }
    assert_eq!(
        unit_root_res,
        Err(SystemdLifecycleSettingsError::InvalidPosixRootPath {
            field: SystemdSettingsField::UnitFileRootDir,
        })
    );
    assert_eq!(
        coincident_res,
        Err(SystemdLifecycleSettingsError::CoincidentRootPaths)
    );
    assert_eq!(
        empty_priv_res,
        Err(SystemdLifecycleSettingsError::EmptyAllowedSet {
            field: SystemdSettingsField::AllowedPrivilegeScopes,
        })
    );
    assert_eq!(
        empty_lock_res,
        Err(SystemdLifecycleSettingsError::EmptyAllowedSet {
            field: SystemdSettingsField::AllowedLockScopes,
        })
    );
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-TRY-NEW-LOCK-LEASE-TTL-OUT-OF-RANGE, BRANCH-TRY-NEW-SUPERVISOR-DEADLINE-OUT-OF-RANGE, BRANCH-TRY-NEW-SHUTDOWN-GRACE-OUT-OF-RANGE, BRANCH-TRY-NEW-SHUTDOWN-GRACE-EXCEEDS-DEADLINE
/// Contract: try_new refuses out-of-range lock lease TTL, supervisor deadline, shutdown grace period, and shutdown grace exceeding supervisor deadline.
/// Arrange: constructor params violating lower/upper bounds of lease TTL, deadline, shutdown grace, and grace > deadline.
/// Act: invoke SystemdLifecycleSettings::try_new on each invalid parameter set.
/// Assert: each call returns the exact typed range or ordering refusal carrying exact bounds.
#[test]
fn try_new_refuses_lease_deadline_and_shutdown_grace_violations() {
    // Arrange
    let lease_low = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            lock_lease_ttl_millis: Some(MIN_LIFECYCLE_LEASE_TTL_MILLIS - 1),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let lease_high = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            lock_lease_ttl_millis: Some(MAX_LIFECYCLE_LEASE_TTL_MILLIS + 1),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let deadline_low = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            supervisor_deadline_millis: Some(MIN_LIFECYCLE_DEADLINE_MILLIS - 1),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let deadline_high = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            supervisor_deadline_millis: Some(MAX_LIFECYCLE_DEADLINE_MILLIS + 1),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let grace_low = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            systemctl_shutdown_grace_millis: Some(MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS - 1),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let grace_high = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            systemctl_shutdown_grace_millis: Some(MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS + 1),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let grace_exceeds_deadline = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            supervisor_deadline_millis: Some(2_000),
            systemctl_shutdown_grace_millis: Some(2_001),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let r_lease_low = SystemdLifecycleSettings::try_new(lease_low);
    let r_lease_high = SystemdLifecycleSettings::try_new(lease_high);
    let r_deadline_low = SystemdLifecycleSettings::try_new(deadline_low);
    let r_deadline_high = SystemdLifecycleSettings::try_new(deadline_high);
    let r_grace_low = SystemdLifecycleSettings::try_new(grace_low);
    let r_grace_high = SystemdLifecycleSettings::try_new(grace_high);
    let r_grace_exceeds = SystemdLifecycleSettings::try_new(grace_exceeds_deadline);

    // Assert
    assert_eq!(
        r_lease_low,
        Err(SystemdLifecycleSettingsError::LockLeaseTtlOutOfRange {
            millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS - 1,
            min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
            max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
        })
    );
    assert_eq!(
        r_lease_high,
        Err(SystemdLifecycleSettingsError::LockLeaseTtlOutOfRange {
            millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS + 1,
            min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
            max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
        })
    );
    assert_eq!(
        r_deadline_low,
        Err(
            SystemdLifecycleSettingsError::SupervisorDeadlineOutOfRange {
                millis: MIN_LIFECYCLE_DEADLINE_MILLIS - 1,
                min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
                max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
            }
        )
    );
    assert_eq!(
        r_deadline_high,
        Err(
            SystemdLifecycleSettingsError::SupervisorDeadlineOutOfRange {
                millis: MAX_LIFECYCLE_DEADLINE_MILLIS + 1,
                min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
                max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
            }
        )
    );
    assert_eq!(
        r_grace_low,
        Err(SystemdLifecycleSettingsError::ShutdownGraceOutOfRange {
            millis: MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS - 1,
            min_millis: MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
            max_millis: MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
        })
    );
    assert_eq!(
        r_grace_high,
        Err(SystemdLifecycleSettingsError::ShutdownGraceOutOfRange {
            millis: MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS + 1,
            min_millis: MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
            max_millis: MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
        })
    );
    assert_eq!(
        r_grace_exceeds,
        Err(
            SystemdLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline {
                grace_millis: 2_001,
                deadline_millis: 2_000,
            }
        )
    );
}

/// Covers: XA-01, SI-06@v2, BRANCH-TRY-NEW-RETRY-ATTEMPTS-OUT-OF-RANGE, BRANCH-TRY-NEW-UNEXPECTED-RETRY-BACKOFF, BRANCH-TRY-NEW-MISSING-RETRY-BACKOFF, BRANCH-TRY-NEW-RETRY-BASE-BACKOFF-OUT-OF-RANGE, BRANCH-TRY-NEW-RETRY-MAX-BACKOFF-OUT-OF-RANGE, BRANCH-TRY-NEW-RETRY-MAX-PRECEDES-BASE, BRANCH-TRY-NEW-RETRY-MAX-EXCEEDS-DEADLINE
/// Contract: try_new enforces all retry attempt and retry backoff presence, range, ordering, and supervisor-deadline invariants.
/// Arrange: constructor params violating each retry-attempt and retry-backoff branch.
/// Act: invoke SystemdLifecycleSettings::try_new on each invalid parameter set.
/// Assert: each call returns the exact typed retry refusal variant.
#[test]
fn try_new_refuses_all_retry_and_backoff_violations() {
    // Arrange
    let attempts_oob = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(MAX_SYSTEMD_RETRY_ATTEMPTS + 1),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let unexpected_base = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(0),
            retry_base_backoff_millis: Some(Some(100)),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let unexpected_max = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(0),
            retry_max_backoff_millis: Some(Some(500)),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let missing_base = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(1),
            retry_base_backoff_millis: Some(None),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let missing_max = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(1),
            retry_max_backoff_millis: Some(None),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let base_low = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(1),
            retry_base_backoff_millis: Some(Some(MIN_SYSTEMD_RETRY_BACKOFF_MILLIS - 1)),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let max_high = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(1),
            retry_max_backoff_millis: Some(Some(MAX_SYSTEMD_RETRY_BACKOFF_MILLIS + 1)),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let max_precedes_base = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(2),
            retry_base_backoff_millis: Some(Some(500)),
            retry_max_backoff_millis: Some(Some(499)),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let max_exceeds_deadline = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides {
            supervisor_deadline_millis: Some(1_000),
            systemctl_shutdown_grace_millis: Some(500),
            max_retry_attempts: Some(2),
            retry_base_backoff_millis: Some(Some(100)),
            retry_max_backoff_millis: Some(Some(1_001)),
            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let r_attempts = SystemdLifecycleSettings::try_new(attempts_oob);
    let r_unexp_base = SystemdLifecycleSettings::try_new(unexpected_base);
    let r_unexp_max = SystemdLifecycleSettings::try_new(unexpected_max);
    let r_miss_base = SystemdLifecycleSettings::try_new(missing_base);
    let r_miss_max = SystemdLifecycleSettings::try_new(missing_max);
    let r_base_low = SystemdLifecycleSettings::try_new(base_low);
    let r_max_high = SystemdLifecycleSettings::try_new(max_high);
    let r_precedes = SystemdLifecycleSettings::try_new(max_precedes_base);
    let r_exceeds = SystemdLifecycleSettings::try_new(max_exceeds_deadline);

    // Assert
    assert_eq!(
        r_attempts,
        Err(SystemdLifecycleSettingsError::RetryAttemptsOutOfRange {
            attempts: MAX_SYSTEMD_RETRY_ATTEMPTS + 1,
            max_attempts: MAX_SYSTEMD_RETRY_ATTEMPTS,
        })
    );
    assert_eq!(
        r_unexp_base,
        Err(SystemdLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries)
    );
    assert_eq!(
        r_unexp_max,
        Err(SystemdLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries)
    );
    assert_eq!(
        r_miss_base,
        Err(
            SystemdLifecycleSettingsError::MissingRetryBackoffForRetries {
                field: SystemdSettingsField::RetryBaseBackoffMillis,
            }
        )
    );
    assert_eq!(
        r_miss_max,
        Err(
            SystemdLifecycleSettingsError::MissingRetryBackoffForRetries {
                field: SystemdSettingsField::RetryMaxBackoffMillis,
            }
        )
    );
    assert_eq!(
        r_base_low,
        Err(SystemdLifecycleSettingsError::RetryBaseBackoffOutOfRange {
            millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS - 1,
            min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS,
        })
    );
    assert_eq!(
        r_max_high,
        Err(SystemdLifecycleSettingsError::RetryMaxBackoffOutOfRange {
            millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS + 1,
            min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS,
        })
    );
    assert_eq!(
        r_precedes,
        Err(SystemdLifecycleSettingsError::RetryMaxBackoffPrecedesBase {
            base_millis: 500,
            max_millis: 499,
        })
    );
    assert_eq!(
        r_exceeds,
        Err(
            SystemdLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline {
                max_backoff_millis: 1_001,
                deadline_millis: 1_000,
            }
        )
    );
}
