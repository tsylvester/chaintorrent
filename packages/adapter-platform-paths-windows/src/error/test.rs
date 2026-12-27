//! Unit tests for [`super`] covering Windows KnownFolders identifiers, canonical ordering, permission scopes, and error classification.

use std::collections::BTreeSet;

use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsTransientFailureClass,
    PrincipalPermissionScope, StoreRootKind,
};
use platform_paths_port::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
};

use super::{WindowsKnownFolderKind, WindowsPlatformPathsError, WindowsPlatformPathsErrorKind};

pub(super) fn sample_error_variants() -> [WindowsPlatformPathsError; 10] {
    [
        WindowsPlatformPathsError::UnsupportedPathSyntax {
            actual_syntax: PathSyntaxKind::PosixAbsolute,
        },
        WindowsPlatformPathsError::UnsupportedHostArchitecture {
            architecture: HostArchitectureIdentifier::Aarch64,
        },
        WindowsPlatformPathsError::UnsupportedPermissionScope {
            permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
        WindowsPlatformPathsError::PrincipalScopeDirectoryAccessDenied {
            folder: WindowsKnownFolderKind::LocalAppData,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            store_root: Some(StoreRootKind::Config),
            win32_error_code: Some(5),
        },
        WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
            store_root: StoreRootKind::PlaintextCas,
            actual_bytes: 512,
            max_allowed_bytes: 260,
        },
        WindowsPlatformPathsError::InvalidWindowsAbsolutePath {
            store_root: StoreRootKind::CiphertextStore,
        },
        WindowsPlatformPathsError::CoincidentStoreRoots {
            first_root: StoreRootKind::JobStore,
            second_root: StoreRootKind::Temporary,
        },
        WindowsPlatformPathsError::KnownFolderUnavailable {
            folder: WindowsKnownFolderKind::ProgramData,
            store_root: Some(StoreRootKind::LogsAndMetrics),
            win32_error_code: Some(2),
        },
        WindowsPlatformPathsError::TransientOsDiscoveryFailure {
            transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            folder: WindowsKnownFolderKind::LocalAppData,
            store_root: Some(StoreRootKind::Temporary),
            win32_error_code: Some(170),
        },
        WindowsPlatformPathsError::DiscoveryDeadlineExceeded {
            deadline_millis: 1_500,
            store_root: Some(StoreRootKind::Config),
        },
    ]
}

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: WindowsKnownFolderKind::ALL (2 variants) and WindowsPlatformPathsErrorKind::ALL (10 variants) are strictly ascending in derived Ord and wire_code (1..=N), match BTreeSet iteration order, and WindowsPlatformPathsError orders by variant then field declaration order and is Send + Sync + 'static.
/// Arrange: ALL slices on both unit identifiers, all 10 WindowsPlatformPathsError variants, and two single-field-differing ResolvedPathExceedsByteLimit values.
/// Act:     insert ALL slices into BTreeSet, inspect adjacent Ord and wire_code pairs, compare error variants and field differences, and assert Send + Sync + 'static.
/// Assert:  BTreeSet iteration equals ALL verbatim, adjacent pairs satisfy left < right and consecutive nonzero wire codes 1..=N, error variants ascend in declaration order, and smaller actual_bytes compares less than larger actual_bytes.
#[test]
fn closed_set_identifiers_and_errors_follow_canonical_ascending_order() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    let folder_all = WindowsKnownFolderKind::ALL;
    let kind_all = WindowsPlatformPathsErrorKind::ALL;
    let variants = sample_error_variants();
    let smaller_bytes = WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
        store_root: StoreRootKind::Config,
        actual_bytes: 261,
        max_allowed_bytes: 260,
    };
    let larger_bytes = WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
        store_root: StoreRootKind::Config,
        actual_bytes: 300,
        max_allowed_bytes: 260,
    };

    // Act
    assert_send_sync_static::<WindowsPlatformPathsError>();
    let folder_set: BTreeSet<WindowsKnownFolderKind> = folder_all.into_iter().collect();
    let kind_set: BTreeSet<WindowsPlatformPathsErrorKind> = kind_all.into_iter().collect();
    let folder_ordered: Vec<WindowsKnownFolderKind> = folder_set.into_iter().collect();
    let kind_ordered: Vec<WindowsPlatformPathsErrorKind> = kind_set.into_iter().collect();

    // Assert
    assert_eq!(folder_all.len(), 2);
    assert_eq!(folder_ordered, folder_all);
    for (pair, expected_left_code) in folder_all.windows(2).zip(1_u8..=1_u8) {
        assert!(pair[0] < pair[1]);
        assert_eq!(pair[0].wire_code(), expected_left_code);
        assert_eq!(pair[1].wire_code(), expected_left_code + 1_u8);
    }

    assert_eq!(kind_all.len(), 10);
    assert_eq!(kind_ordered, kind_all);
    for (pair, expected_left_code) in kind_all.windows(2).zip(1_u8..=9_u8) {
        assert!(pair[0] < pair[1]);
        assert_eq!(pair[0].wire_code(), expected_left_code);
        assert_eq!(pair[1].wire_code(), expected_left_code + 1_u8);
    }

    for pair in variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(smaller_bytes < larger_bytes);
} // closed_set_identifiers_and_errors_follow_canonical_ascending_order

/// Covers: SI-03, SI-05, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every variant of WindowsKnownFolderKind and WindowsPlatformPathsErrorKind maps to its distinct canonical lowercase snake-case spelling and distinct nonzero u8 wire code in 1..=N.
/// Arrange: expected (variant, name, wire_code) tables for all 2 WindowsKnownFolderKind variants and all 10 WindowsPlatformPathsErrorKind variants.
/// Act:     call name() and wire_code() on every variant and collect uniqueness sets.
/// Assert:  every spelling and wire code matches its table entry exactly, all wire codes are nonzero, and all spellings and wire codes are distinct within each enum.
#[test]
fn identifier_spellings_and_wire_codes_match_canonical_tables() {
    // Arrange
    let folder_cases = [
        (WindowsKnownFolderKind::LocalAppData, "local_app_data", 1_u8),
        (WindowsKnownFolderKind::ProgramData, "program_data", 2_u8),
    ];
    let kind_cases = [
        (
            WindowsPlatformPathsErrorKind::UnsupportedPathSyntax,
            "unsupported_path_syntax",
            1_u8,
        ),
        (
            WindowsPlatformPathsErrorKind::UnsupportedHostArchitecture,
            "unsupported_host_architecture",
            2_u8,
        ),
        (
            WindowsPlatformPathsErrorKind::UnsupportedPermissionScope,
            "unsupported_permission_scope",
            3_u8,
        ),
        (
            WindowsPlatformPathsErrorKind::PrincipalScopeDirectoryAccessDenied,
            "principal_scope_directory_access_denied",
            4_u8,
        ),
        (
            WindowsPlatformPathsErrorKind::ResolvedPathExceedsByteLimit,
            "resolved_path_exceeds_byte_limit",
            5_u8,
        ),
        (
            WindowsPlatformPathsErrorKind::InvalidWindowsAbsolutePath,
            "invalid_windows_absolute_path",
            6_u8,
        ),
        (
            WindowsPlatformPathsErrorKind::CoincidentStoreRoots,
            "coincident_store_roots",
            7_u8,
        ),
        (
            WindowsPlatformPathsErrorKind::KnownFolderUnavailable,
            "known_folder_unavailable",
            8_u8,
        ),
        (
            WindowsPlatformPathsErrorKind::TransientOsDiscoveryFailure,
            "transient_os_discovery_failure",
            9_u8,
        ),
        (
            WindowsPlatformPathsErrorKind::DiscoveryDeadlineExceeded,
            "discovery_deadline_exceeded",
            10_u8,
        ),
    ];

    // Act
    let folder_names: BTreeSet<&str> = folder_cases.iter().map(|(v, _, _)| v.name()).collect();
    let folder_codes: BTreeSet<u8> = folder_cases.iter().map(|(v, _, _)| v.wire_code()).collect();
    let kind_names: BTreeSet<&str> = kind_cases.iter().map(|(v, _, _)| v.name()).collect();
    let kind_codes: BTreeSet<u8> = kind_cases.iter().map(|(v, _, _)| v.wire_code()).collect();

    // Assert
    for (variant, expected_name, expected_code) in folder_cases {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_ne!(variant.wire_code(), 0_u8);
    }
    assert_eq!(folder_names.len(), WindowsKnownFolderKind::ALL.len());
    assert_eq!(folder_codes.len(), WindowsKnownFolderKind::ALL.len());

    for (variant, expected_name, expected_code) in kind_cases {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_ne!(variant.wire_code(), 0_u8);
    }
    assert_eq!(kind_names.len(), WindowsPlatformPathsErrorKind::ALL.len());
    assert_eq!(kind_codes.len(), WindowsPlatformPathsErrorKind::ALL.len());
} // identifier_spellings_and_wire_codes_match_canonical_tables

/// Covers: SI-03, SI-05, BRANCH-KNOWN-FOLDER-LOCAL-APP-DATA-SCOPE
/// Contract: WindowsKnownFolderKind::LocalAppData binds to PrincipalPermissionScope::HolderUserExclusive.
/// Arrange: WindowsKnownFolderKind::LocalAppData.
/// Act:     call permission_scope().
/// Assert:  returns PrincipalPermissionScope::HolderUserExclusive.
#[test]
fn known_folder_local_app_data_maps_to_holder_user_exclusive_scope() {
    // Arrange
    let folder = WindowsKnownFolderKind::LocalAppData;

    // Act
    let scope = folder.permission_scope();

    // Assert
    assert_eq!(scope, PrincipalPermissionScope::HolderUserExclusive);
} // known_folder_local_app_data_maps_to_holder_user_exclusive_scope

/// Covers: SI-03, SI-05, BRANCH-KNOWN-FOLDER-PROGRAM-DATA-SCOPE
/// Contract: WindowsKnownFolderKind::ProgramData binds to PrincipalPermissionScope::ServicePrincipalExclusive.
/// Arrange: WindowsKnownFolderKind::ProgramData.
/// Act:     call permission_scope().
/// Assert:  returns PrincipalPermissionScope::ServicePrincipalExclusive.
#[test]
fn known_folder_program_data_maps_to_service_principal_exclusive_scope() {
    // Arrange
    let folder = WindowsKnownFolderKind::ProgramData;

    // Act
    let scope = folder.permission_scope();

    // Assert
    assert_eq!(scope, PrincipalPermissionScope::ServicePrincipalExclusive);
} // known_folder_program_data_maps_to_service_principal_exclusive_scope

/// Covers: SI-03, XA-04, BRANCH-CLASSIFY-HOST-SELECTION-REFUSAL
/// Contract: UnsupportedPathSyntax and UnsupportedHostArchitecture classify as ValueRefusal under AdapterSelectionAndHostDetection with SelectSupportedPlatformMember recovery.
/// Arrange: UnsupportedPathSyntax and UnsupportedHostArchitecture error instances paired with expected kinds.
/// Act:     inspect kind(), disposition(), failed_capability(), and recovery_action() on each variant.
/// Assert:  each variant yields its matching kind, ValueRefusal, AdapterSelectionAndHostDetection, and SelectSupportedPlatformMember.
#[test]
fn host_selection_refusals_classify_as_adapter_selection_value_refusals() {
    // Arrange
    let cases = [
        (
            WindowsPlatformPathsError::UnsupportedPathSyntax {
                actual_syntax: PathSyntaxKind::PosixAbsolute,
            },
            WindowsPlatformPathsErrorKind::UnsupportedPathSyntax,
        ),
        (
            WindowsPlatformPathsError::UnsupportedHostArchitecture {
                architecture: HostArchitectureIdentifier::X86_64,
            },
            WindowsPlatformPathsErrorKind::UnsupportedHostArchitecture,
        ),
    ];

    for (error, expected_kind) in cases {
        // Act
        let kind = error.kind();
        let disposition = error.disposition();
        let capability = error.failed_capability();
        let recovery = error.recovery_action();

        // Assert
        assert_eq!(kind, expected_kind);
        assert_eq!(disposition, PlatformPathsDisposition::ValueRefusal);
        assert_eq!(
            capability,
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection
        );
        assert_eq!(
            recovery,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember
        );
    }
} // host_selection_refusals_classify_as_adapter_selection_value_refusals

/// Covers: SI-05, XA-04, BRANCH-CLASSIFY-PERMISSION-SCOPE-REFUSAL
/// Contract: UnsupportedPermissionScope classifies as ValueRefusal and PrincipalScopeDirectoryAccessDenied classifies as PreEffectFailure, both under HolderPrincipalScope with VerifyHolderPrincipalPermissions recovery.
/// Arrange: UnsupportedPermissionScope and PrincipalScopeDirectoryAccessDenied paired with their expected kinds and dispositions.
/// Act:     inspect kind(), disposition(), failed_capability(), and recovery_action() on each variant.
/// Assert:  each variant yields its matching kind and disposition, HolderPrincipalScope, and VerifyHolderPrincipalPermissions.
#[test]
fn permission_scope_refusals_classify_under_holder_principal_scope() {
    // Arrange
    let cases = [
        (
            WindowsPlatformPathsError::UnsupportedPermissionScope {
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            },
            WindowsPlatformPathsErrorKind::UnsupportedPermissionScope,
            PlatformPathsDisposition::ValueRefusal,
        ),
        (
            WindowsPlatformPathsError::PrincipalScopeDirectoryAccessDenied {
                folder: WindowsKnownFolderKind::ProgramData,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
                store_root: None,
                win32_error_code: Some(5),
            },
            WindowsPlatformPathsErrorKind::PrincipalScopeDirectoryAccessDenied,
            PlatformPathsDisposition::PreEffectFailure,
        ),
    ];

    for (error, expected_kind, expected_disposition) in cases {
        // Act
        let kind = error.kind();
        let disposition = error.disposition();
        let capability = error.failed_capability();
        let recovery = error.recovery_action();

        // Assert
        assert_eq!(kind, expected_kind);
        assert_eq!(disposition, expected_disposition);
        assert_eq!(
            capability,
            PlatformPathsFailedCapability::HolderPrincipalScope
        );
        assert_eq!(
            recovery,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions
        );
    }
} // permission_scope_refusals_classify_under_holder_principal_scope

/// Covers: SI-03, ST-02, XA-04, BRANCH-CLASSIFY-STORE-ROOT-LAYOUT-REFUSAL
/// Contract: ResolvedPathExceedsByteLimit, InvalidWindowsAbsolutePath, and CoincidentStoreRoots classify as ValueRefusal under StoreRootDirectoryLayout with ConfigureDistinctBoundedStoreRoots recovery.
/// Arrange: all three store-root layout refusal variants paired with their expected kinds.
/// Act:     inspect kind(), disposition(), failed_capability(), and recovery_action() on each variant.
/// Assert:  each variant yields its matching kind, ValueRefusal, StoreRootDirectoryLayout, and ConfigureDistinctBoundedStoreRoots.
#[test]
fn store_root_layout_refusals_classify_under_store_root_directory_layout() {
    // Arrange
    let cases = [
        (
            WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
                store_root: StoreRootKind::PlaintextCas,
                actual_bytes: 512,
                max_allowed_bytes: 260,
            },
            WindowsPlatformPathsErrorKind::ResolvedPathExceedsByteLimit,
        ),
        (
            WindowsPlatformPathsError::InvalidWindowsAbsolutePath {
                store_root: StoreRootKind::CiphertextStore,
            },
            WindowsPlatformPathsErrorKind::InvalidWindowsAbsolutePath,
        ),
        (
            WindowsPlatformPathsError::CoincidentStoreRoots {
                first_root: StoreRootKind::Config,
                second_root: StoreRootKind::JobStore,
            },
            WindowsPlatformPathsErrorKind::CoincidentStoreRoots,
        ),
    ];

    for (error, expected_kind) in cases {
        // Act
        let kind = error.kind();
        let disposition = error.disposition();
        let capability = error.failed_capability();
        let recovery = error.recovery_action();

        // Assert
        assert_eq!(kind, expected_kind);
        assert_eq!(disposition, PlatformPathsDisposition::ValueRefusal);
        assert_eq!(
            capability,
            PlatformPathsFailedCapability::StoreRootDirectoryLayout
        );
        assert_eq!(
            recovery,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
        );
    }
} // store_root_layout_refusals_classify_under_store_root_directory_layout

/// Covers: SI-03, ST-02, XA-04, BRANCH-CLASSIFY-OS-DISCOVERY-FAILURE
/// Contract: KnownFolderUnavailable, TransientOsDiscoveryFailure, and DiscoveryDeadlineExceeded classify as PreEffectFailure under OsDirectoryDiscoveryBoundary with RetryDiscoveryOrRunRepair recovery.
/// Arrange: all three OS discovery boundary failure variants paired with their expected kinds.
/// Act:     inspect kind(), disposition(), failed_capability(), and recovery_action() on each variant.
/// Assert:  each variant yields its matching kind, PreEffectFailure, OsDirectoryDiscoveryBoundary, and RetryDiscoveryOrRunRepair.
#[test]
fn os_discovery_failures_classify_under_os_directory_discovery_boundary() {
    // Arrange
    let cases = [
        (
            WindowsPlatformPathsError::KnownFolderUnavailable {
                folder: WindowsKnownFolderKind::LocalAppData,
                store_root: Some(StoreRootKind::Config),
                win32_error_code: Some(2),
            },
            WindowsPlatformPathsErrorKind::KnownFolderUnavailable,
        ),
        (
            WindowsPlatformPathsError::TransientOsDiscoveryFailure {
                transient_class:
                    PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                folder: WindowsKnownFolderKind::ProgramData,
                store_root: None,
                win32_error_code: None,
            },
            WindowsPlatformPathsErrorKind::TransientOsDiscoveryFailure,
        ),
        (
            WindowsPlatformPathsError::DiscoveryDeadlineExceeded {
                deadline_millis: 500,
                store_root: Some(StoreRootKind::Temporary),
            },
            WindowsPlatformPathsErrorKind::DiscoveryDeadlineExceeded,
        ),
    ];

    for (error, expected_kind) in cases {
        // Act
        let kind = error.kind();
        let disposition = error.disposition();
        let capability = error.failed_capability();
        let recovery = error.recovery_action();

        // Assert
        assert_eq!(kind, expected_kind);
        assert_eq!(disposition, PlatformPathsDisposition::PreEffectFailure);
        assert_eq!(
            capability,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
        );
        assert_eq!(
            recovery,
            PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
        );
    }
} // os_discovery_failures_classify_under_os_directory_discovery_boundary
