//! Unit tests for [`super`] covering Linux error classification, family-error mapping, and secret-free Display/Debug/Error::source behavior.

use std::error::Error as _;

use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootKind,
};
use platform_paths_port::error::{
    MemberSourceErrorParams, PlatformPathsDisposition, PlatformPathsError,
    PlatformPathsFailedCapability, PlatformPathsFailureContext,
    PlatformPathsFailureContextOverrides, PlatformPathsRecoveryAction,
    build_platform_paths_failure_context,
};

use super::interface::{
    LinuxEnvironmentVariable, LinuxEnvironmentVariableAdmissionError, LinuxPlatformPathsError,
};
use super::mock::{
    LinuxPlatformPathsErrorMappingParamsOverrides, build_linux_platform_paths_error_mapping_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-03, BRANCH-CLASSIFY-HOST-SELECTION-REFUSAL
/// Contract: UnsupportedPathSyntax and UnsupportedHostArchitecture classify as non-transient host-selection value refusals with None transient_class and None store_root.
/// Arrange: UnsupportedPathSyntax(WindowsAbsolute) and UnsupportedHostArchitecture(Aarch64).
/// Act: query disposition(), failed_capability(), recovery_action(), transient_class(), and store_root() on both variants.
/// Assert: both return ValueRefusal, AdapterSelectionAndHostDetection, SelectSupportedPlatformMember, None transient_class, and None store_root.
#[test]
fn classify_host_selection_refusal_variants() {
    // Arrange
    let cases = [
        LinuxPlatformPathsError::UnsupportedPathSyntax {
            requested_syntax: PathSyntaxKind::WindowsAbsolute,
        },
        LinuxPlatformPathsError::UnsupportedHostArchitecture {
            requested_architecture: HostArchitectureIdentifier::Aarch64,
        },
    ];

    // Act
    let classifications: Vec<_> = cases
        .into_iter()
        .map(|err| {
            (
                err.disposition(),
                err.failed_capability(),
                err.recovery_action(),
                err.transient_class(),
                err.store_root(),
            )
        })
        .collect();

    // Assert
    for (disposition, capability, action, transient_class, store_root) in classifications {
        assert_eq!(disposition, PlatformPathsDisposition::ValueRefusal);
        assert_eq!(
            capability,
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection
        );
        assert_eq!(
            action,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember
        );
        assert_eq!(transient_class, None);
        assert_eq!(store_root, None);
    }
} // classify_host_selection_refusal_variants

/// Covers: SI-03, SI-05, ST-02, BRANCH-CLASSIFY-MISSING-ENV-VAR-FAILURE
/// Contract: MissingRequiredEnvironmentVariable classifies as a non-transient pre-effect OS directory-discovery failure attributed to its store_root.
/// Arrange: MissingRequiredEnvironmentVariable for XdgStateHome, ServicePrincipalExclusive, and LogsAndMetrics.
/// Act: query disposition(), failed_capability(), recovery_action(), transient_class(), and store_root().
/// Assert: returns PreEffectFailure, OsDirectoryDiscoveryBoundary, RetryDiscoveryOrRunRepair, None transient_class, and Some(LogsAndMetrics).
#[test]
fn classify_missing_required_environment_variable_failure() {
    // Arrange
    let err = LinuxPlatformPathsError::MissingRequiredEnvironmentVariable {
        variable: LinuxEnvironmentVariable::XdgStateHome,
        permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        store_root: StoreRootKind::LogsAndMetrics,
    };

    // Act
    let disposition = err.disposition();
    let capability = err.failed_capability();
    let action = err.recovery_action();
    let transient_class = err.transient_class();
    let store_root = err.store_root();

    // Assert
    assert_eq!(disposition, PlatformPathsDisposition::PreEffectFailure);
    assert_eq!(
        capability,
        PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
    );
    assert_eq!(
        action,
        PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
    );
    assert_eq!(transient_class, None);
    assert_eq!(store_root, Some(StoreRootKind::LogsAndMetrics));
} // classify_missing_required_environment_variable_failure

/// Covers: SI-03, ST-02, BRANCH-CLASSIFY-LAYOUT-AND-COINCIDENCE-REFUSAL
/// Contract: InvalidEnvironmentVariableEncoding, RelativeOrNonCanonicalPath, PathExceedsByteLimit, and CoincidentStoreRoots classify as non-transient store-root layout value refusals attributed to their offending store root (first_root on collision).
/// Arrange: one sample of each of the four layout and coincidence refusal variants paired with its expected StoreRootKind.
/// Act: query disposition(), failed_capability(), recovery_action(), transient_class(), and store_root() on each variant.
/// Assert: all four return ValueRefusal, StoreRootDirectoryLayout, ConfigureDistinctBoundedStoreRoots, None transient_class, and Some(expected_root).
#[test]
fn classify_layout_and_coincidence_refusal_variants() {
    // Arrange
    let cases = [
        (
            LinuxPlatformPathsError::InvalidEnvironmentVariableEncoding {
                variable: LinuxEnvironmentVariable::XdgConfigHome,
                store_root: StoreRootKind::Config,
            },
            StoreRootKind::Config,
        ),
        (
            LinuxPlatformPathsError::RelativeOrNonCanonicalPath {
                store_root: StoreRootKind::PlaintextCas,
            },
            StoreRootKind::PlaintextCas,
        ),
        (
            LinuxPlatformPathsError::PathExceedsByteLimit {
                store_root: StoreRootKind::CiphertextStore,
                actual_bytes: 5_000,
                max_allowed_bytes: 4_096,
            },
            StoreRootKind::CiphertextStore,
        ),
        (
            LinuxPlatformPathsError::CoincidentStoreRoots {
                first_root: StoreRootKind::JobStore,
                second_root: StoreRootKind::Temporary,
            },
            StoreRootKind::JobStore,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(err, expected_root)| {
            (
                err.disposition(),
                err.failed_capability(),
                err.recovery_action(),
                err.transient_class(),
                err.store_root(),
                expected_root,
            )
        })
        .collect();

    // Assert
    for (disposition, capability, action, transient_class, store_root, expected_root) in results {
        assert_eq!(disposition, PlatformPathsDisposition::ValueRefusal);
        assert_eq!(
            capability,
            PlatformPathsFailedCapability::StoreRootDirectoryLayout
        );
        assert_eq!(
            action,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
        );
        assert_eq!(transient_class, None);
        assert_eq!(store_root, Some(expected_root));
    }
} // classify_layout_and_coincidence_refusal_variants

/// Covers: SI-05, BRANCH-CLASSIFY-PRINCIPAL-PERMISSION-REFUSAL
/// Contract: PrincipalPermissionBoundaryViolation classifies as a non-transient holder-principal value refusal attributed to its store_root.
/// Arrange: PrincipalPermissionBoundaryViolation for CiphertextStore and HolderUserExclusive.
/// Act: query disposition(), failed_capability(), recovery_action(), transient_class(), and store_root().
/// Assert: returns ValueRefusal, HolderPrincipalScope, VerifyHolderPrincipalPermissions, None transient_class, and Some(CiphertextStore).
#[test]
fn classify_principal_permission_boundary_violation_refusal() {
    // Arrange
    let err = LinuxPlatformPathsError::PrincipalPermissionBoundaryViolation {
        store_root: StoreRootKind::CiphertextStore,
        permission_scope: PrincipalPermissionScope::HolderUserExclusive,
    };

    // Act
    let disposition = err.disposition();
    let capability = err.failed_capability();
    let action = err.recovery_action();
    let transient_class = err.transient_class();
    let store_root = err.store_root();

    // Assert
    assert_eq!(disposition, PlatformPathsDisposition::ValueRefusal);
    assert_eq!(
        capability,
        PlatformPathsFailedCapability::HolderPrincipalScope
    );
    assert_eq!(
        action,
        PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions
    );
    assert_eq!(transient_class, None);
    assert_eq!(store_root, Some(StoreRootKind::CiphertextStore));
} // classify_principal_permission_boundary_violation_refusal

/// Covers: SI-03, XA-04, BRANCH-CLASSIFY-TRANSIENT-AND-DEADLINE-FAILURE
/// Contract: TransientOsLookupFailure and DiscoveryDeadlineExceeded classify as pre-effect OS directory-discovery failures preserving transient_class (Some vs None) and optional store_root.
/// Arrange: TransientOsLookupFailure with Some(Temporary) and DiscoveryDeadlineExceeded with None store_root.
/// Act: query disposition(), failed_capability(), recovery_action(), transient_class(), and store_root() on both variants.
/// Assert: both return PreEffectFailure, OsDirectoryDiscoveryBoundary, and RetryDiscoveryOrRunRepair, with Some(transient_class)/Some(Temporary) on transient failure and None/None on deadline failure.
#[test]
fn classify_transient_os_lookup_and_discovery_deadline_failures() {
    // Arrange
    let transient = LinuxPlatformPathsError::TransientOsLookupFailure {
        transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
        store_root: Some(StoreRootKind::Temporary),
        attempts_exhausted: 3,
    };
    let deadline = LinuxPlatformPathsError::DiscoveryDeadlineExceeded {
        deadline_millis: 500,
        store_root: None,
    };

    // Act
    let transient_tuple = (
        transient.disposition(),
        transient.failed_capability(),
        transient.recovery_action(),
        transient.transient_class(),
        transient.store_root(),
    );
    let deadline_tuple = (
        deadline.disposition(),
        deadline.failed_capability(),
        deadline.recovery_action(),
        deadline.transient_class(),
        deadline.store_root(),
    );

    // Assert
    assert_eq!(
        transient_tuple,
        (
            PlatformPathsDisposition::PreEffectFailure,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
            PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
            Some(PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy),
            Some(StoreRootKind::Temporary),
        )
    );
    assert_eq!(
        deadline_tuple,
        (
            PlatformPathsDisposition::PreEffectFailure,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
            PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
            None,
            None,
        )
    );
} // classify_transient_os_lookup_and_discovery_deadline_failures

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-MAP-ERROR-WITH-BASE-CONTEXT
/// Contract: into_platform_paths_error with Some(base_context) preserves execution_key and principal_form, stamps member = Some(Linux), resolves store_root via self.store_root().or(base_context.store_root), stamps authoritative capability/recovery/disposition, and preserves self for downcasting with zero unconsumed single-use inputs.
/// Arrange: caller base_context built via build_platform_paths_failure_context carrying non-Linux member and Temporary store_root, paired with one error owning Config store_root and one error owning None store_root.
/// Act: map both errors through into_platform_paths_error using build_linux_platform_paths_error_mapping_params.
/// Assert: whole-error equality matches expected PlatformPathsError, downcast_member_source recovers each exact LinuxPlatformPathsError, and unconsumed single-use inputs are empty.
#[test]
fn into_platform_paths_error_with_base_context_preserves_caller_fields_and_stamps_linux() {
    // Arrange
    let base_context = build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
        member: Some(Some(PlatformPathsIdentifier::Windows)),
        store_root: Some(Some(StoreRootKind::Temporary)),
        failed_capability: Some(PlatformPathsFailedCapability::ExecutionIdempotencyGuard),
        recovery_action: Some(PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey),
        ..Default::default()
    });
    let params = build_linux_platform_paths_error_mapping_params(
        LinuxPlatformPathsErrorMappingParamsOverrides {
            base_context: Some(Some(base_context)),
        },
    );
    let err_with_root = LinuxPlatformPathsError::PathExceedsByteLimit {
        store_root: StoreRootKind::Config,
        actual_bytes: 5_000,
        max_allowed_bytes: 4_096,
    };
    let err_without_root = LinuxPlatformPathsError::DiscoveryDeadlineExceeded {
        deadline_millis: 250,
        store_root: None,
    };

    // Act
    let mapped_with_root = err_with_root.into_platform_paths_error(params);
    let mapped_without_root = err_without_root.into_platform_paths_error(params);

    // Assert
    let expected_with_root = PlatformPathsError::from_member_source(MemberSourceErrorParams {
        disposition: PlatformPathsDisposition::ValueRefusal,
        context: PlatformPathsFailureContext {
            execution_key: base_context.execution_key,
            member: Some(PlatformPathsIdentifier::Linux),
            principal_form: base_context.principal_form,
            store_root: Some(StoreRootKind::Config),
            failed_capability: PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            recovery_action: PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
        },
        source: Box::new(err_with_root),
    });
    let expected_without_root = PlatformPathsError::from_member_source(MemberSourceErrorParams {
        disposition: PlatformPathsDisposition::PreEffectFailure,
        context: PlatformPathsFailureContext {
            execution_key: base_context.execution_key,
            member: Some(PlatformPathsIdentifier::Linux),
            principal_form: base_context.principal_form,
            store_root: Some(StoreRootKind::Temporary),
            failed_capability: PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
            recovery_action: PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
        },
        source: Box::new(err_without_root),
    });
    assert_eq!(mapped_with_root, expected_with_root);
    assert_eq!(
        mapped_with_root.downcast_member_source::<LinuxPlatformPathsError>(),
        Some(&err_with_root)
    );
    assert_eq!(mapped_with_root.unconsumed_single_use_count(), 0);
    assert!(
        mapped_with_root
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );

    assert_eq!(mapped_without_root, expected_without_root);
    assert_eq!(
        mapped_without_root.downcast_member_source::<LinuxPlatformPathsError>(),
        Some(&err_without_root)
    );
    assert_eq!(mapped_without_root.unconsumed_single_use_count(), 0);
    assert!(
        mapped_without_root
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
} // into_platform_paths_error_with_base_context_preserves_caller_fields_and_stamps_linux

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-MAP-ERROR-WITHOUT-BASE-CONTEXT
/// Contract: into_platform_paths_error with None base_context constructs a Linux-stamped PlatformPathsFailureContext with None execution_key and principal_form and preserves self for downcasting with zero unconsumed single-use inputs.
/// Arrange: PrincipalPermissionBoundaryViolation for JobStore and mapping params built with base_context cleared to None.
/// Act: map the error through into_platform_paths_error.
/// Assert: whole-error equality matches expected PlatformPathsError with None execution_key and principal_form, member Some(Linux), downcast_member_source recovers the exact error, and unconsumed single-use inputs are empty.
#[test]
fn into_platform_paths_error_without_base_context_stamps_linux_and_clears_optional_fields() {
    // Arrange
    let err = LinuxPlatformPathsError::PrincipalPermissionBoundaryViolation {
        store_root: StoreRootKind::JobStore,
        permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
    };
    let params = build_linux_platform_paths_error_mapping_params(
        LinuxPlatformPathsErrorMappingParamsOverrides {
            base_context: Some(None),
        },
    );

    // Act
    let mapped = err.into_platform_paths_error(params);

    // Assert
    let expected = PlatformPathsError::from_member_source(MemberSourceErrorParams {
        disposition: PlatformPathsDisposition::ValueRefusal,
        context: PlatformPathsFailureContext {
            execution_key: None,
            member: Some(PlatformPathsIdentifier::Linux),
            principal_form: None,
            store_root: Some(StoreRootKind::JobStore),
            failed_capability: PlatformPathsFailedCapability::HolderPrincipalScope,
            recovery_action: PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        },
        source: Box::new(err),
    });
    assert_eq!(mapped, expected);
    assert_eq!(
        mapped.downcast_member_source::<LinuxPlatformPathsError>(),
        Some(&err)
    );
    assert_eq!(mapped.unconsumed_single_use_count(), 0);
    assert!(mapped.into_unconsumed_single_use_inputs().is_empty());
} // into_platform_paths_error_without_base_context_stamps_linux_and_clears_optional_fields

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-SECRET-SAFE-DISPLAY-AND-SOURCE
/// Contract: Display and Debug on all LinuxEnvironmentVariableAdmissionError and LinuxPlatformPathsError variants render non-empty secret-free canonical identifier spellings and bounded limits, both types are Send + Sync + 'static, and Error::source returns None.
/// Arrange: both LinuxEnvironmentVariableAdmissionError variants and all ten LinuxPlatformPathsError variants with expected canonical substrings.
/// Act: format each error with Display and Debug and query std::error::Error::source.
/// Assert: Send + Sync + 'static holds, every Display and Debug string is non-empty and contains expected canonical identifiers and limits, and Error::source returns None on every variant.
#[test]
fn secret_safe_display_debug_and_none_source_across_all_error_variants() {
    // Arrange
    assert_send_sync_static::<LinuxEnvironmentVariableAdmissionError>();
    assert_send_sync_static::<LinuxPlatformPathsError>();
    let admission_cases = [
        (
            LinuxEnvironmentVariableAdmissionError::UnknownEnvironmentVariableName,
            "unknown",
        ),
        (
            LinuxEnvironmentVariableAdmissionError::OutOfRangeWireCode { wire_code: 9_u8 },
            "9",
        ),
    ];
    let error_cases: [(LinuxPlatformPathsError, &[&str]); 10] = [
        (
            LinuxPlatformPathsError::UnsupportedPathSyntax {
                requested_syntax: PathSyntaxKind::WindowsAbsolute,
            },
            &["windows_absolute"],
        ),
        (
            LinuxPlatformPathsError::UnsupportedHostArchitecture {
                requested_architecture: HostArchitectureIdentifier::Aarch64,
            },
            &["aarch64"],
        ),
        (
            LinuxPlatformPathsError::MissingRequiredEnvironmentVariable {
                variable: LinuxEnvironmentVariable::XdgDataHome,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                store_root: StoreRootKind::PlaintextCas,
            },
            &["XDG_DATA_HOME", "holder_user_exclusive", "plaintext_cas"],
        ),
        (
            LinuxPlatformPathsError::InvalidEnvironmentVariableEncoding {
                variable: LinuxEnvironmentVariable::XdgCacheHome,
                store_root: StoreRootKind::Temporary,
            },
            &["XDG_CACHE_HOME", "temporary"],
        ),
        (
            LinuxPlatformPathsError::RelativeOrNonCanonicalPath {
                store_root: StoreRootKind::Config,
            },
            &["config"],
        ),
        (
            LinuxPlatformPathsError::PathExceedsByteLimit {
                store_root: StoreRootKind::CiphertextStore,
                actual_bytes: 4_500,
                max_allowed_bytes: 4_096,
            },
            &["ciphertext_store", "4500", "4096"],
        ),
        (
            LinuxPlatformPathsError::CoincidentStoreRoots {
                first_root: StoreRootKind::PlaintextCas,
                second_root: StoreRootKind::CiphertextStore,
            },
            &["plaintext_cas", "ciphertext_store"],
        ),
        (
            LinuxPlatformPathsError::PrincipalPermissionBoundaryViolation {
                store_root: StoreRootKind::JobStore,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
            },
            &["job_store", "service_principal_exclusive"],
        ),
        (
            LinuxPlatformPathsError::TransientOsLookupFailure {
                transient_class:
                    PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                store_root: Some(StoreRootKind::LogsAndMetrics),
                attempts_exhausted: 2,
            },
            &[
                "platform_directory_api_temporarily_unavailable",
                "logs_and_metrics",
                "2",
            ],
        ),
        (
            LinuxPlatformPathsError::DiscoveryDeadlineExceeded {
                deadline_millis: 750,
                store_root: None,
            },
            &["750"],
        ),
    ];

    // Act
    let admission_outputs: Vec<_> = admission_cases
        .into_iter()
        .map(|(err, token)| {
            (
                err.to_string(),
                format!("{err:?}"),
                err.source().is_none(),
                token,
            )
        })
        .collect();
    let error_outputs: Vec<_> = error_cases
        .into_iter()
        .map(|(err, tokens)| {
            (
                err.to_string(),
                format!("{err:?}"),
                err.source().is_none(),
                err.failed_capability().name(),
                err.recovery_action().name(),
                tokens,
            )
        })
        .collect();

    // Assert
    for (display, debug, source_is_none, token) in admission_outputs {
        assert!(!display.is_empty());
        assert!(!debug.is_empty());
        assert!(source_is_none);
        assert!(display.to_ascii_lowercase().contains(token));
    }
    for (display, debug, source_is_none, capability_name, recovery_name, tokens) in error_outputs {
        assert!(!display.is_empty());
        assert!(!debug.is_empty());
        assert!(source_is_none);
        assert!(display.contains(capability_name));
        assert!(display.contains(recovery_name));
        for token in tokens {
            assert!(display.contains(token));
        }
    }
} // secret_safe_display_debug_and_none_source_across_all_error_variants
