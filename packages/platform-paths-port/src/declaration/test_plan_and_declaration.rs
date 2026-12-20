//! Unit tests covering plan parameters and operational call bounds in [`super`].

use std::collections::BTreeSet;

use super::{
    HostArchitectureIdentifier, MAX_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_MILLIS, MAX_STORE_ROOT_PATH_BYTES, MIN_DISCOVERY_DEADLINE_MILLIS,
    MIN_RETRY_BACKOFF_MILLIS, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsCallBounds,
    PlatformPathsCallBoundsConstructorParamsOverrides, PlatformPathsDeclarationError,
    PlatformPathsPlanParameters, PlatformPathsPlanParametersConstructorParamsOverrides,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope,
    StoreRootPathByteLimitConstructorParamsOverrides, StoreRootSlotSpec,
    ValidatedStoreRootSlotSpecParamsOverrides, build_platform_paths_call_bounds_constructor_params,
    build_platform_paths_plan_parameters_constructor_params, build_store_root_path_byte_limit,
    build_validated_store_root_slot_spec_params,
};

/// Covers: SI-03, SI-05, ST-02, BRANCH-PLAN-PARAMS-PATH-BYTES-OUT-OF-BOUNDS
/// Contract: PlatformPathsPlanParameters::try_new refuses max_path_bytes outside [MIN_STORE_ROOT_PATH_BYTES, MAX_STORE_ROOT_PATH_BYTES] with PathBytesOutOfBounds.
/// Arrange: plan parameter constructor params with 15 and 4_097 bytes.
/// Act: invoke PlatformPathsPlanParameters::try_new on both out-of-range inputs.
/// Assert: both calls return Err(PathBytesOutOfBounds) carrying the rejected value and declared bounds.
#[test]
fn plan_parameters_try_new_refuses_out_of_bounds_path_bytes() {
    // Arrange
    let below_min = MIN_STORE_ROOT_PATH_BYTES
        .checked_sub(1_u16)
        .expect("below-min path byte limit");
    let above_max = MAX_STORE_ROOT_PATH_BYTES
        .checked_add(1_u16)
        .expect("above-max path byte limit");
    let low_params = build_platform_paths_plan_parameters_constructor_params(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            max_path_bytes: Some(below_min),
            ..Default::default()
        },
    );
    let high_params = build_platform_paths_plan_parameters_constructor_params(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            max_path_bytes: Some(above_max),
            ..Default::default()
        },
    );

    // Act
    let low_res = PlatformPathsPlanParameters::try_new(low_params);
    let high_res = PlatformPathsPlanParameters::try_new(high_params);

    // Assert
    assert_eq!(
        low_res,
        Err(PlatformPathsDeclarationError::PathBytesOutOfBounds {
            max_path_bytes: below_min,
            min_allowed: MIN_STORE_ROOT_PATH_BYTES,
            max_allowed: MAX_STORE_ROOT_PATH_BYTES,
        })
    );
    assert_eq!(
        high_res,
        Err(PlatformPathsDeclarationError::PathBytesOutOfBounds {
            max_path_bytes: above_max,
            min_allowed: MIN_STORE_ROOT_PATH_BYTES,
            max_allowed: MAX_STORE_ROOT_PATH_BYTES,
        })
    );
} // plan_parameters_try_new_refuses_out_of_bounds_path_bytes

/// Covers: SI-03, SI-05, ST-02, BRANCH-PLAN-PARAMS-VALID
/// Contract: PlatformPathsPlanParameters::try_new admits valid path-byte ceilings, exposes all five accessors, and derives StoreRootSlotSpec infallibly via to_store_root_slot_spec.
/// Arrange: valid plan parameters for WindowsAbsolute, Aarch64, ServicePrincipalExclusive, and 1_024 bytes.
/// Act: call PlatformPathsPlanParameters::try_new and project to_store_root_slot_spec.
/// Assert: all accessors match the inputs and to_store_root_slot_spec equals StoreRootSlotSpec::from_validated with the same fields.
#[test]
fn plan_parameters_try_new_admits_valid_params_and_derives_slot_spec() {
    // Arrange
    let expected_limit =
        build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(1_024),
        });
    let params = build_platform_paths_plan_parameters_constructor_params(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            target_path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            target_architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            max_path_bytes: Some(1_024),
        },
    );

    // Act
    let plan = PlatformPathsPlanParameters::try_new(params).expect("valid plan parameters");
    let slot_spec = plan.to_store_root_slot_spec();

    // Assert
    assert_eq!(plan.target_path_syntax(), PathSyntaxKind::WindowsAbsolute);
    assert_eq!(
        plan.target_architecture(),
        HostArchitectureIdentifier::Aarch64
    );
    assert_eq!(
        plan.permission_scope(),
        PrincipalPermissionScope::ServicePrincipalExclusive
    );
    assert_eq!(plan.path_byte_limit(), expected_limit);
    assert_eq!(plan.max_path_bytes(), 1_024);
    assert_eq!(
        slot_spec,
        StoreRootSlotSpec::from_validated(build_validated_store_root_slot_spec_params(
            ValidatedStoreRootSlotSpecParamsOverrides {
                path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
                path_byte_limit: Some(expected_limit),
            }
        ))
    );
} // plan_parameters_try_new_admits_valid_params_and_derives_slot_spec

/// Covers: SI-03, BRANCH-CALL-BOUNDS-DEADLINE-OUT-OF-BOUNDS
/// Contract: PlatformPathsCallBounds::try_new refuses deadlines outside [MIN_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_DEADLINE_MILLIS].
/// Arrange: call-bounds constructor params with deadline_millis set to 0, 49, and 30_001.
/// Act: invoke PlatformPathsCallBounds::try_new on each out-of-range deadline.
/// Assert: every call returns Err(DeadlineMillisOutOfBounds) with exact bounds.
#[test]
fn call_bounds_refuses_out_of_bounds_deadlines() {
    // Arrange
    let below_min = MIN_DISCOVERY_DEADLINE_MILLIS
        .checked_sub(1_u64)
        .expect("below-min deadline");
    let above_max = MAX_DISCOVERY_DEADLINE_MILLIS
        .checked_add(1_u64)
        .expect("above-max deadline");
    let cases = [
        (
            "BRANCH-CALL-BOUNDS-DEADLINE-OUT-OF-BOUNDS:zero",
            build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    deadline_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            Err(PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
                deadline_millis: 0_u64,
                min_allowed: 50_u64,
                max_allowed: 30_000_u64,
            }),
        ),
        (
            "BRANCH-CALL-BOUNDS-DEADLINE-OUT-OF-BOUNDS:below_min",
            build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    deadline_millis: Some(below_min),
                    ..Default::default()
                },
            ),
            Err(PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
                deadline_millis: 49_u64,
                min_allowed: 50_u64,
                max_allowed: 30_000_u64,
            }),
        ),
        (
            "BRANCH-CALL-BOUNDS-DEADLINE-OUT-OF-BOUNDS:above_max",
            build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    deadline_millis: Some(above_max),
                    ..Default::default()
                },
            ),
            Err(PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
                deadline_millis: 30_001_u64,
                min_allowed: 50_u64,
                max_allowed: 30_000_u64,
            }),
        ),
    ];

    // Act
    let results = cases.map(|(case_name, params, expected)| {
        (
            case_name,
            PlatformPathsCallBounds::try_new(params),
            expected,
        )
    });

    // Assert
    for (case_name, result, expected) in results {
        assert_eq!(result, expected, "{case_name}");
    }
} // call_bounds_refuses_out_of_bounds_deadlines

/// Covers: SI-03, BRANCH-CALL-BOUNDS-RETRY-ATTEMPTS-EXCEED-MAX
/// Contract: PlatformPathsCallBounds::try_new refuses max_retry_attempts exceeding MAX_DISCOVERY_RETRY_ATTEMPTS when deadline is valid.
/// Arrange: call-bounds constructor params with valid deadline and max_retry_attempts set to MAX_DISCOVERY_RETRY_ATTEMPTS + 1.
/// Act: invoke PlatformPathsCallBounds::try_new.
/// Assert: returns Err(RetryAttemptsExceedMaximum { max_retry_attempts: 4, max_allowed: 3 }).
#[test]
fn call_bounds_refuses_retry_attempts_exceeding_maximum() {
    // Arrange
    let above_max = MAX_DISCOVERY_RETRY_ATTEMPTS
        .checked_add(1_u8)
        .expect("above-max retries");
    let params = build_platform_paths_call_bounds_constructor_params(
        PlatformPathsCallBoundsConstructorParamsOverrides {
            max_retry_attempts: Some(above_max),
            ..Default::default()
        },
    );

    // Act
    let result = PlatformPathsCallBounds::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PlatformPathsDeclarationError::RetryAttemptsExceedMaximum {
            max_retry_attempts: 4,
            max_allowed: MAX_DISCOVERY_RETRY_ATTEMPTS,
        })
    );
} // call_bounds_refuses_retry_attempts_exceeding_maximum

/// Covers: SI-03, BRANCH-CALL-BOUNDS-ZERO-RETRY-INCONSISTENT
/// Contract: PlatformPathsCallBounds::try_new refuses max_retry_attempts == 0 paired with non-zero backoff or non-empty retryable_transient_failures.
/// Arrange: zero-attempt params with non-zero backoff and empty failures, and zero-attempt params with zero backoff and non-empty failures.
/// Act: invoke PlatformPathsCallBounds::try_new on both inconsistent zero-retry inputs.
/// Assert: both calls return Err(RetryConfigInconsistentWithZeroAttempts).
#[test]
fn call_bounds_refuses_inconsistent_zero_retry_configuration() {
    // Arrange
    let stale_backoff = build_platform_paths_call_bounds_constructor_params(
        PlatformPathsCallBoundsConstructorParamsOverrides {
            max_retry_attempts: Some(0),
            retry_base_backoff_millis: Some(MIN_RETRY_BACKOFF_MILLIS),
            retryable_transient_failures: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let stale_failures = build_platform_paths_call_bounds_constructor_params(
        PlatformPathsCallBoundsConstructorParamsOverrides {
            max_retry_attempts: Some(0),
            retry_base_backoff_millis: Some(0),
            retryable_transient_failures: Some(
                [PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy]
                    .into_iter()
                    .collect(),
            ),
            ..Default::default()
        },
    );

    // Act
    let res_backoff = PlatformPathsCallBounds::try_new(stale_backoff);
    let res_failures = PlatformPathsCallBounds::try_new(stale_failures);

    // Assert
    assert_eq!(
        res_backoff,
        Err(PlatformPathsDeclarationError::RetryConfigInconsistentWithZeroAttempts)
    );
    assert_eq!(
        res_failures,
        Err(PlatformPathsDeclarationError::RetryConfigInconsistentWithZeroAttempts)
    );
} // call_bounds_refuses_inconsistent_zero_retry_configuration

/// Covers: SI-03, BRANCH-CALL-BOUNDS-BACKOFF-OUT-OF-BOUNDS
/// Contract: PlatformPathsCallBounds::try_new refuses retry_base_backoff_millis outside [MIN_RETRY_BACKOFF_MILLIS, MAX_RETRY_BACKOFF_MILLIS] when retries are enabled.
/// Arrange: retry-enabled call-bounds params with backoff set to 0, 9, and 5_001.
/// Act: invoke PlatformPathsCallBounds::try_new on each out-of-range backoff.
/// Assert: every call returns Err(RetryBackoffMillisOutOfBounds) carrying the rejected backoff and declared bounds.
#[test]
fn call_bounds_refuses_out_of_bounds_retry_backoff() {
    // Arrange
    let below_min = MIN_RETRY_BACKOFF_MILLIS
        .checked_sub(1_u64)
        .expect("below-min backoff");
    let above_max = MAX_RETRY_BACKOFF_MILLIS
        .checked_add(1_u64)
        .expect("above-max backoff");
    let cases = [
        (
            "BRANCH-CALL-BOUNDS-BACKOFF-OUT-OF-BOUNDS:zero",
            build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    max_retry_attempts: Some(1),
                    retry_base_backoff_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            Err(
                PlatformPathsDeclarationError::RetryBackoffMillisOutOfBounds {
                    retry_base_backoff_millis: 0_u64,
                    min_allowed: 10_u64,
                    max_allowed: 5_000_u64,
                },
            ),
        ),
        (
            "BRANCH-CALL-BOUNDS-BACKOFF-OUT-OF-BOUNDS:below_min",
            build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    max_retry_attempts: Some(1),
                    retry_base_backoff_millis: Some(below_min),
                    ..Default::default()
                },
            ),
            Err(
                PlatformPathsDeclarationError::RetryBackoffMillisOutOfBounds {
                    retry_base_backoff_millis: 9_u64,
                    min_allowed: 10_u64,
                    max_allowed: 5_000_u64,
                },
            ),
        ),
        (
            "BRANCH-CALL-BOUNDS-BACKOFF-OUT-OF-BOUNDS:above_max",
            build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    max_retry_attempts: Some(1),
                    retry_base_backoff_millis: Some(above_max),
                    ..Default::default()
                },
            ),
            Err(
                PlatformPathsDeclarationError::RetryBackoffMillisOutOfBounds {
                    retry_base_backoff_millis: 5_001_u64,
                    min_allowed: 10_u64,
                    max_allowed: 5_000_u64,
                },
            ),
        ),
    ];

    // Act
    let results = cases.map(|(case_name, params, expected)| {
        (
            case_name,
            PlatformPathsCallBounds::try_new(params),
            expected,
        )
    });

    // Assert
    for (case_name, result, expected) in results {
        assert_eq!(result, expected, "{case_name}");
    }
} // call_bounds_refuses_out_of_bounds_retry_backoff

/// Covers: SI-03, BRANCH-CALL-BOUNDS-EMPTY-TRANSIENT-FAILURES
/// Contract: PlatformPathsCallBounds::try_new refuses enabling retries when retryable_transient_failures is empty.
/// Arrange: valid deadline, max_retry_attempts = 1, valid backoff, and empty retryable_transient_failures.
/// Act: invoke PlatformPathsCallBounds::try_new.
/// Assert: returns Err(EmptyRetryableTransientFailures).
#[test]
fn call_bounds_refuses_empty_transient_failures_when_retries_enabled() {
    // Arrange
    let params = build_platform_paths_call_bounds_constructor_params(
        PlatformPathsCallBoundsConstructorParamsOverrides {
            max_retry_attempts: Some(1),
            retry_base_backoff_millis: Some(MIN_RETRY_BACKOFF_MILLIS),
            retryable_transient_failures: Some(BTreeSet::new()),
            ..Default::default()
        },
    );

    // Act
    let result = PlatformPathsCallBounds::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PlatformPathsDeclarationError::EmptyRetryableTransientFailures)
    );
} // call_bounds_refuses_empty_transient_failures_when_retries_enabled

/// Covers: SI-03, BRANCH-CALL-BOUNDS-VALID-NO-RETRIES, BRANCH-CALL-BOUNDS-VALID-WITH-RETRIES
/// Contract: PlatformPathsCallBounds::try_new admits bounded no-retry and retry-enabled bounds and exposes all four accessors accurately.
/// Arrange: valid zero-retry params at MIN_DISCOVERY_DEADLINE_MILLIS and valid retry-enabled params at MAX_DISCOVERY_DEADLINE_MILLIS and MAX_DISCOVERY_RETRY_ATTEMPTS.
/// Act: construct both call-bounds values via try_new and inspect all four accessors.
/// Assert: both return Ok and expose the exact deadline_millis, max_retry_attempts, retry_base_backoff_millis, and retryable_transient_failures.
#[test]
fn call_bounds_admits_valid_no_retry_and_retry_enabled_configurations() {
    // Arrange
    let no_retry_params = build_platform_paths_call_bounds_constructor_params(
        PlatformPathsCallBoundsConstructorParamsOverrides {
            deadline_millis: Some(MIN_DISCOVERY_DEADLINE_MILLIS),
            max_retry_attempts: Some(0),
            retry_base_backoff_millis: Some(0),
            retryable_transient_failures: Some(BTreeSet::new()),
        },
    );
    let single_failure: BTreeSet<PlatformPathsTransientFailureClass> =
        [PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable]
            .into_iter()
            .collect();
    let with_retry_params = build_platform_paths_call_bounds_constructor_params(
        PlatformPathsCallBoundsConstructorParamsOverrides {
            deadline_millis: Some(MAX_DISCOVERY_DEADLINE_MILLIS),
            max_retry_attempts: Some(MAX_DISCOVERY_RETRY_ATTEMPTS),
            retry_base_backoff_millis: Some(MAX_RETRY_BACKOFF_MILLIS),
            retryable_transient_failures: Some(single_failure.clone()),
        },
    );

    // Act
    let no_retry = PlatformPathsCallBounds::try_new(no_retry_params).expect("valid no-retry");
    let with_retry =
        PlatformPathsCallBounds::try_new(with_retry_params).expect("valid retry-enabled bounds");

    // Assert
    assert_eq!(no_retry.deadline_millis(), MIN_DISCOVERY_DEADLINE_MILLIS);
    assert_eq!(no_retry.max_retry_attempts(), 0);
    assert_eq!(no_retry.retry_base_backoff_millis(), 0);
    assert!(no_retry.retryable_transient_failures().is_empty());

    assert_eq!(with_retry.deadline_millis(), MAX_DISCOVERY_DEADLINE_MILLIS);
    assert_eq!(
        with_retry.max_retry_attempts(),
        MAX_DISCOVERY_RETRY_ATTEMPTS
    );
    assert_eq!(
        with_retry.retry_base_backoff_millis(),
        MAX_RETRY_BACKOFF_MILLIS
    );
    assert_eq!(with_retry.retryable_transient_failures(), &single_failure);
} // call_bounds_admits_valid_no_retry_and_retry_enabled_configurations
