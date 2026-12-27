//! Unit tests covering `WindowsServiceLifecycleSettings::try_new` and read-only accessors for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope,
    LifecyclePrivilegeScope, LifecycleRestartPolicy, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};

use super::{
    DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS, DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR,
    DEFAULT_WINDOWS_SERVICE_NAME_PREFIX, DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
    DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS, MAX_WINDOWS_LOCK_ROOT_BYTES,
    MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES, MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS, MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
    MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS, MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
    WindowsServiceLifecycleSettings, WindowsServiceLifecycleSettingsConstructorParamsOverrides,
    WindowsServiceLifecycleSettingsError, WindowsServiceSettingsField,
    WindowsServiceSettingsSchemaVersion,
    build_windows_service_lifecycle_settings_constructor_params,
};

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-TRY-NEW-VALID
/// Contract: try_new admits valid parameters and exposes exact read-only accessors alongside fixed Windows/SystemElevated SCM hardening constants.
/// Arrange: default valid zero-retry constructor params and valid bounded-retry constructor params with all lock scopes.
/// Act: invoke WindowsServiceLifecycleSettings::try_new on both parameter sets.
/// Assert: both return Ok and all accessors return exact admitted values and fixed non-widening Windows SCM constants.
#[test]
fn try_new_admits_valid_zero_retry_and_bounded_retry_settings() {
    // Arrange
    let zero_retry_params = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides::default(),
    );
    let retry_params = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            service_name_prefix: Some("ct.svc-01_prod".to_owned()),
            lock_root_dir: Some(r"D:\var\ct_locks.v1\console\com0".to_owned()),
            allowed_lock_scopes: Some(LifecycleLockScope::ALL.into_iter().collect()),
            default_restart_policy: Some(LifecycleRestartPolicy::Always),
            lock_lease_ttl_millis: Some(MIN_LIFECYCLE_LEASE_TTL_MILLIS),
            supervisor_deadline_millis: Some(5_000),
            scm_shutdown_grace_millis: Some(5_000),
            max_retry_attempts: Some(MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS),
            retry_base_backoff_millis: Some(Some(MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS)),
            retry_max_backoff_millis: Some(Some(MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS)),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let zero_retry = WindowsServiceLifecycleSettings::try_new(zero_retry_params);
    let bounded_retry = WindowsServiceLifecycleSettings::try_new(retry_params);

    // Assert
    let Ok(zero_settings) = zero_retry else {
        panic!("expected default zero-retry settings to admit");
    };
    assert_eq!(
        zero_settings.member_id(),
        LifecycleIdentifier::WindowsService
    );
    assert_eq!(
        zero_settings.host_platform(),
        LifecycleHostPlatform::Windows
    );
    assert_eq!(
        zero_settings.privilege_scope(),
        LifecyclePrivilegeScope::SystemElevated
    );
    assert!(zero_settings.forbid_interactive_desktop());
    assert!(zero_settings.require_quoted_binary_path());
    assert!(zero_settings.forbid_shell_execution());
    assert_eq!(
        zero_settings.schema_version(),
        WindowsServiceSettingsSchemaVersion::V1
    );
    assert_eq!(
        zero_settings.service_name_prefix().as_str(),
        DEFAULT_WINDOWS_SERVICE_NAME_PREFIX
    );
    assert_eq!(
        zero_settings.lock_root_dir(),
        DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR
    );
    assert_eq!(
        zero_settings.allowed_lock_scopes(),
        &BTreeSet::from([LifecycleLockScope::MachineSingleInstance])
    );
    assert_eq!(
        zero_settings.default_restart_policy(),
        LifecycleRestartPolicy::OnFailure
    );
    assert_eq!(
        zero_settings.lock_lease_ttl_millis(),
        DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS
    );
    assert_eq!(
        zero_settings.supervisor_deadline_millis(),
        DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS
    );
    assert_eq!(
        zero_settings.scm_shutdown_grace_millis(),
        DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS
    );
    assert_eq!(
        zero_settings.max_retry_attempts(),
        DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS
    );
    assert_eq!(zero_settings.retry_base_backoff_millis(), None);
    assert_eq!(zero_settings.retry_max_backoff_millis(), None);

    let Ok(retry_settings) = bounded_retry else {
        panic!("expected bounded-retry settings to admit");
    };
    assert_eq!(
        retry_settings.service_name_prefix().as_str(),
        "ct.svc-01_prod"
    );
    assert_eq!(
        retry_settings.lock_root_dir(),
        r"D:\var\ct_locks.v1\console\com0"
    );
    assert_eq!(
        retry_settings.max_retry_attempts(),
        MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS
    );
    assert_eq!(
        retry_settings.retry_base_backoff_millis(),
        Some(MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS)
    );
    assert_eq!(
        retry_settings.retry_max_backoff_millis(),
        Some(MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS)
    );
}

/// Covers: XA-01, SI-06@v2, BRANCH-TRY-NEW-DECLARATION-REFUSAL, BRANCH-TRY-NEW-SERVICE-NAME-PREFIX-TOO-LONG
/// Contract: try_new wraps LifecycleUnitName::try_new refusals unchanged and refuses valid unit names exceeding 32 bytes.
/// Arrange: invalid empty/traversal prefixes and a 33-byte valid LifecycleUnitName prefix.
/// Act: call WindowsServiceLifecycleSettings::try_new on each case.
/// Assert: invalid unit names return Declaration(InvalidUnitName { .. }) and 33-byte prefix returns ServiceNamePrefixExceedsMaximum.
#[test]
fn try_new_refuses_invalid_and_oversized_service_name_prefixes() {
    // Arrange
    let empty_prefix = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            service_name_prefix: Some(String::new()),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let traversal_prefix = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            service_name_prefix: Some("ct..svc".to_owned()),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let too_long_prefix = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            service_name_prefix: Some("a".repeat(MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES + 1)),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let empty_err = WindowsServiceLifecycleSettings::try_new(empty_prefix);
    let traversal_err = WindowsServiceLifecycleSettings::try_new(traversal_prefix);
    let too_long_err = WindowsServiceLifecycleSettings::try_new(too_long_prefix);

    // Assert
    assert_eq!(
        empty_err,
        Err(WindowsServiceLifecycleSettingsError::Declaration(
            LifecycleDeclarationError::InvalidUnitName { byte_length: 0 },
        ))
    );
    assert_eq!(
        traversal_err,
        Err(WindowsServiceLifecycleSettingsError::Declaration(
            LifecycleDeclarationError::InvalidUnitName { byte_length: 7 },
        ))
    );
    assert_eq!(
        too_long_err,
        Err(
            WindowsServiceLifecycleSettingsError::ServiceNamePrefixExceedsMaximum {
                actual_bytes: 33,
                max_bytes: MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES,
            }
        )
    );
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-TRY-NEW-INVALID-WINDOWS-LOCK-ROOT-PATH, BRANCH-TRY-NEW-EMPTY-ALLOWED-LOCK-SCOPES
/// Contract: try_new refuses every non-canonical Windows lock root path (too short, oversized, lowercase drive, relative, UNC, device prefix, forward slash, trailing/double backslash, traversal, trailing dot, disallowed byte, reserved DOS device name with or without extension) and empty lock scopes.
/// Arrange: invalid Windows lock root path corpus plus an empty allowed_lock_scopes set.
/// Act: invoke WindowsServiceLifecycleSettings::try_new on every invalid root and on empty scopes.
/// Assert: every invalid path returns InvalidWindowsLockRootPath and empty scopes return EmptyAllowedLockScopes.
#[test]
fn try_new_refuses_invalid_windows_lock_root_paths_and_empty_lock_scopes() {
    // Arrange
    let oversized_root = format!(r"C:\{}", "a".repeat(MAX_WINDOWS_LOCK_ROOT_BYTES - 2));
    let invalid_roots = [
        "".to_owned(),
        r"C:\".to_owned(),
        oversized_root,
        r"c:\ProgramData\locks".to_owned(),
        r"1:\ProgramData\locks".to_owned(),
        r"ProgramData\locks".to_owned(),
        r"\\server\share\locks".to_owned(),
        r"\\?\C:\locks".to_owned(),
        r"\\.\C:\locks".to_owned(),
        "C:/ProgramData/locks".to_owned(),
        r"C:\ProgramData/locks".to_owned(),
        r"C:\ProgramData\locks\".to_owned(),
        r"C:\ProgramData\\locks".to_owned(),
        r"C:\ProgramData\.\locks".to_owned(),
        r"C:\ProgramData\..\locks".to_owned(),
        r"C:\ProgramData\locks.".to_owned(),
        "C:\\ProgramData\\locks\0x".to_owned(),
        r"C:\Program Data\locks".to_owned(),
        r"C:\ProgramData\CON".to_owned(),
        r"C:\ProgramData\prn.txt".to_owned(),
        r"C:\ProgramData\Aux".to_owned(),
        r"C:\ProgramData\nul.lock".to_owned(),
        r"C:\ProgramData\COM1".to_owned(),
        r"C:\ProgramData\com9.dat".to_owned(),
        r"C:\ProgramData\LPT1".to_owned(),
        r"C:\ProgramData\lpt9.log".to_owned(),
    ];
    let empty_scopes_params = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            allowed_lock_scopes: Some(BTreeSet::new()),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let root_results: Vec<_> = invalid_roots
        .iter()
        .map(|root| {
            let params = build_windows_service_lifecycle_settings_constructor_params(
                WindowsServiceLifecycleSettingsConstructorParamsOverrides {
                    lock_root_dir: Some(root.clone()),
                    ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
                },
            );
            (
                root.clone(),
                WindowsServiceLifecycleSettings::try_new(params),
            )
        })
        .collect();
    let empty_scopes_res = WindowsServiceLifecycleSettings::try_new(empty_scopes_params);

    // Assert
    for (root, res) in root_results {
        assert_eq!(
            res,
            Err(WindowsServiceLifecycleSettingsError::InvalidWindowsLockRootPath),
            "expected refusal for lock_root_dir {root:?}"
        );
    }
    assert_eq!(
        empty_scopes_res,
        Err(WindowsServiceLifecycleSettingsError::EmptyAllowedLockScopes)
    );
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-TRY-NEW-LOCK-LEASE-TTL-OUT-OF-RANGE, BRANCH-TRY-NEW-SUPERVISOR-DEADLINE-OUT-OF-RANGE, BRANCH-TRY-NEW-SHUTDOWN-GRACE-OUT-OF-RANGE, BRANCH-TRY-NEW-SHUTDOWN-GRACE-EXCEEDS-DEADLINE
/// Contract: try_new refuses out-of-range lock lease TTL, supervisor deadline, shutdown grace, and shutdown grace exceeding supervisor deadline.
/// Arrange: out-of-range low/high boundary params for lease TTL, supervisor deadline, shutdown grace, and grace > deadline.
/// Act: invoke WindowsServiceLifecycleSettings::try_new on each parameter set.
/// Assert: each returns the exact typed range or ordering refusal variant.
#[test]
fn try_new_refuses_out_of_range_lease_deadline_and_shutdown_grace() {
    // Arrange
    let lease_low = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            lock_lease_ttl_millis: Some(MIN_LIFECYCLE_LEASE_TTL_MILLIS - 1),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let lease_high = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            lock_lease_ttl_millis: Some(MAX_LIFECYCLE_LEASE_TTL_MILLIS + 1),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let deadline_low = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            supervisor_deadline_millis: Some(MIN_LIFECYCLE_DEADLINE_MILLIS - 1),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let deadline_high = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            supervisor_deadline_millis: Some(MAX_LIFECYCLE_DEADLINE_MILLIS + 1),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let grace_low = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            scm_shutdown_grace_millis: Some(MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS - 1),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let grace_high = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            supervisor_deadline_millis: Some(120_000),
            scm_shutdown_grace_millis: Some(MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS + 1),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let grace_gt_deadline = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            supervisor_deadline_millis: Some(1_000),
            scm_shutdown_grace_millis: Some(2_000),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let r_lease_low = WindowsServiceLifecycleSettings::try_new(lease_low);
    let r_lease_high = WindowsServiceLifecycleSettings::try_new(lease_high);
    let r_deadline_low = WindowsServiceLifecycleSettings::try_new(deadline_low);
    let r_deadline_high = WindowsServiceLifecycleSettings::try_new(deadline_high);
    let r_grace_low = WindowsServiceLifecycleSettings::try_new(grace_low);
    let r_grace_high = WindowsServiceLifecycleSettings::try_new(grace_high);
    let r_grace_gt = WindowsServiceLifecycleSettings::try_new(grace_gt_deadline);

    // Assert
    assert_eq!(
        r_lease_low,
        Err(
            WindowsServiceLifecycleSettingsError::LockLeaseTtlOutOfRange {
                millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS - 1,
                min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
                max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
            }
        )
    );
    assert_eq!(
        r_lease_high,
        Err(
            WindowsServiceLifecycleSettingsError::LockLeaseTtlOutOfRange {
                millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS + 1,
                min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
                max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
            }
        )
    );
    assert_eq!(
        r_deadline_low,
        Err(
            WindowsServiceLifecycleSettingsError::SupervisorDeadlineOutOfRange {
                millis: MIN_LIFECYCLE_DEADLINE_MILLIS - 1,
                min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
                max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
            }
        )
    );
    assert_eq!(
        r_deadline_high,
        Err(
            WindowsServiceLifecycleSettingsError::SupervisorDeadlineOutOfRange {
                millis: MAX_LIFECYCLE_DEADLINE_MILLIS + 1,
                min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
                max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
            }
        )
    );
    assert_eq!(
        r_grace_low,
        Err(
            WindowsServiceLifecycleSettingsError::ShutdownGraceOutOfRange {
                millis: MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS - 1,
                min_millis: MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
                max_millis: MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
            }
        )
    );
    assert_eq!(
        r_grace_high,
        Err(
            WindowsServiceLifecycleSettingsError::ShutdownGraceOutOfRange {
                millis: MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS + 1,
                min_millis: MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
                max_millis: MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
            }
        )
    );
    assert_eq!(
        r_grace_gt,
        Err(
            WindowsServiceLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline {
                grace_millis: 2_000,
                deadline_millis: 1_000,
            }
        )
    );
}

/// Covers: XA-01, SI-06@v2, BRANCH-TRY-NEW-RETRY-ATTEMPTS-OUT-OF-RANGE, BRANCH-TRY-NEW-UNEXPECTED-RETRY-BACKOFF, BRANCH-TRY-NEW-MISSING-RETRY-BACKOFF, BRANCH-TRY-NEW-RETRY-BASE-BACKOFF-OUT-OF-RANGE, BRANCH-TRY-NEW-RETRY-MAX-BACKOFF-OUT-OF-RANGE, BRANCH-TRY-NEW-RETRY-MAX-PRECEDES-BASE, BRANCH-TRY-NEW-RETRY-MAX-EXCEEDS-DEADLINE
/// Contract: try_new enforces retry attempt ceilings, backoff presence coupling, backoff range bounds, base <= max ordering, and max <= supervisor_deadline_millis.
/// Arrange: constructor params violating each retry and backoff invariant individually.
/// Act: invoke WindowsServiceLifecycleSettings::try_new on each violating parameter set.
/// Assert: each returns the exact typed retry/backoff refusal variant.
#[test]
fn try_new_refuses_invalid_retry_attempts_and_backoff_configurations() {
    // Arrange
    let attempts_high = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS + 1),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let unexpected_base = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(0),
            retry_base_backoff_millis: Some(Some(100)),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let unexpected_max = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(0),
            retry_max_backoff_millis: Some(Some(1_000)),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let missing_base = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(1),
            retry_base_backoff_millis: Some(None),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let missing_max = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(1),
            retry_max_backoff_millis: Some(None),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let base_low = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(1),
            retry_base_backoff_millis: Some(Some(MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS - 1)),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let max_high = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(1),
            retry_max_backoff_millis: Some(Some(MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS + 1)),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let max_precedes_base = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(2),
            retry_base_backoff_millis: Some(Some(500)),
            retry_max_backoff_millis: Some(Some(100)),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );
    let max_exceeds_deadline = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides {
            supervisor_deadline_millis: Some(1_000),
            scm_shutdown_grace_millis: Some(500),
            max_retry_attempts: Some(1),
            retry_base_backoff_millis: Some(Some(100)),
            retry_max_backoff_millis: Some(Some(2_000)),
            ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let r_attempts_high = WindowsServiceLifecycleSettings::try_new(attempts_high);
    let r_unexpected_base = WindowsServiceLifecycleSettings::try_new(unexpected_base);
    let r_unexpected_max = WindowsServiceLifecycleSettings::try_new(unexpected_max);
    let r_missing_base = WindowsServiceLifecycleSettings::try_new(missing_base);
    let r_missing_max = WindowsServiceLifecycleSettings::try_new(missing_max);
    let r_base_low = WindowsServiceLifecycleSettings::try_new(base_low);
    let r_max_high = WindowsServiceLifecycleSettings::try_new(max_high);
    let r_max_precedes_base = WindowsServiceLifecycleSettings::try_new(max_precedes_base);
    let r_max_exceeds_deadline = WindowsServiceLifecycleSettings::try_new(max_exceeds_deadline);

    // Assert
    assert_eq!(
        r_attempts_high,
        Err(
            WindowsServiceLifecycleSettingsError::RetryAttemptsOutOfRange {
                attempts: 4,
                max_attempts: MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
            }
        )
    );
    assert_eq!(
        r_unexpected_base,
        Err(WindowsServiceLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries)
    );
    assert_eq!(
        r_unexpected_max,
        Err(WindowsServiceLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries)
    );
    assert_eq!(
        r_missing_base,
        Err(
            WindowsServiceLifecycleSettingsError::MissingRetryBackoffForRetries {
                field: WindowsServiceSettingsField::RetryBaseBackoffMillis,
            }
        )
    );
    assert_eq!(
        r_missing_max,
        Err(
            WindowsServiceLifecycleSettingsError::MissingRetryBackoffForRetries {
                field: WindowsServiceSettingsField::RetryMaxBackoffMillis,
            }
        )
    );
    assert_eq!(
        r_base_low,
        Err(
            WindowsServiceLifecycleSettingsError::RetryBaseBackoffOutOfRange {
                millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS - 1,
                min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        r_max_high,
        Err(
            WindowsServiceLifecycleSettingsError::RetryMaxBackoffOutOfRange {
                millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS + 1,
                min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        r_max_precedes_base,
        Err(
            WindowsServiceLifecycleSettingsError::RetryMaxBackoffPrecedesBase {
                base_millis: 500,
                max_millis: 100,
            }
        )
    );
    assert_eq!(
        r_max_exceeds_deadline,
        Err(
            WindowsServiceLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline {
                max_backoff_millis: 2_000,
                deadline_millis: 1_000,
            }
        )
    );
}
