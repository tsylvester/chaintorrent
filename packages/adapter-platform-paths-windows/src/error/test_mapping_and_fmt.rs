//! Unit tests for [`super`] covering optional diagnostic projections, `PlatformPathsError` mapping, and secret-free `Display` / `Error::source`.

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
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::WINDOWS_PLATFORM_PATHS_MEMBER;

use super::test::sample_error_variants;
use super::{WindowsKnownFolderKind, WindowsPlatformPathsError};

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-PROJECT-OPTIONAL-DIAGNOSTICS
/// Contract: store_root(), known_folder(), transient_failure_class(), and win32_error_code() project exact closed-set and numeric diagnostics across all 10 variants (including Some and None optional fields).
/// Arrange: all 10 WindowsPlatformPathsError variants paired with their expected (store_root, known_folder, transient_failure_class, win32_error_code) tuples.
/// Act:     invoke all four projection accessors on every case.
/// Assert:  every projected Option matches its expected closed-set or numeric value verbatim.
#[test]
fn optional_diagnostic_projections_match_every_variant() {
    // Arrange
    let cases = [
        (
            WindowsPlatformPathsError::UnsupportedPathSyntax {
                actual_syntax: PathSyntaxKind::PosixAbsolute,
            },
            None,
            None,
            None,
            None,
        ),
        (
            WindowsPlatformPathsError::UnsupportedHostArchitecture {
                architecture: HostArchitectureIdentifier::Aarch64,
            },
            None,
            None,
            None,
            None,
        ),
        (
            WindowsPlatformPathsError::UnsupportedPermissionScope {
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            },
            None,
            None,
            None,
            None,
        ),
        (
            WindowsPlatformPathsError::PrincipalScopeDirectoryAccessDenied {
                folder: WindowsKnownFolderKind::LocalAppData,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                store_root: Some(StoreRootKind::Config),
                win32_error_code: Some(5),
            },
            Some(StoreRootKind::Config),
            Some(WindowsKnownFolderKind::LocalAppData),
            None,
            Some(5),
        ),
        (
            WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
                store_root: StoreRootKind::PlaintextCas,
                actual_bytes: 512,
                max_allowed_bytes: 260,
            },
            Some(StoreRootKind::PlaintextCas),
            None,
            None,
            None,
        ),
        (
            WindowsPlatformPathsError::InvalidWindowsAbsolutePath {
                store_root: StoreRootKind::CiphertextStore,
            },
            Some(StoreRootKind::CiphertextStore),
            None,
            None,
            None,
        ),
        (
            WindowsPlatformPathsError::CoincidentStoreRoots {
                first_root: StoreRootKind::JobStore,
                second_root: StoreRootKind::Temporary,
            },
            Some(StoreRootKind::JobStore),
            None,
            None,
            None,
        ),
        (
            WindowsPlatformPathsError::KnownFolderUnavailable {
                folder: WindowsKnownFolderKind::ProgramData,
                store_root: None,
                win32_error_code: None,
            },
            None,
            Some(WindowsKnownFolderKind::ProgramData),
            None,
            None,
        ),
        (
            WindowsPlatformPathsError::TransientOsDiscoveryFailure {
                transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                folder: WindowsKnownFolderKind::LocalAppData,
                store_root: Some(StoreRootKind::LogsAndMetrics),
                win32_error_code: Some(170),
            },
            Some(StoreRootKind::LogsAndMetrics),
            Some(WindowsKnownFolderKind::LocalAppData),
            Some(PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy),
            Some(170),
        ),
        (
            WindowsPlatformPathsError::DiscoveryDeadlineExceeded {
                deadline_millis: 750,
                store_root: Some(StoreRootKind::Temporary),
            },
            Some(StoreRootKind::Temporary),
            None,
            None,
            None,
        ),
    ];

    for (error, expected_root, expected_folder, expected_transient, expected_code) in cases {
        // Act
        let root = error.store_root();
        let folder = error.known_folder();
        let transient = error.transient_failure_class();
        let code = error.win32_error_code();

        // Assert
        assert_eq!(root, expected_root);
        assert_eq!(folder, expected_folder);
        assert_eq!(transient, expected_transient);
        assert_eq!(code, expected_code);
    }
} // optional_diagnostic_projections_match_every_variant

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-MAP-INTO-PLATFORM-PATHS-ERROR-DEFAULT-CONTEXT
/// Contract: into_platform_paths_error() and PlatformPathsError::from() build a PlatformPathsError with member = Some(Windows), None execution_key/principal_form, error.store_root(), error.failed_capability(), error.recovery_action(), error.disposition(), zero unconsumed single-use inputs, and downcastable opaque source equal to the original WindowsPlatformPathsError.
/// Arrange: all 10 sample WindowsPlatformPathsError variants.
/// Act:     convert each variant via both into_platform_paths_error() and PlatformPathsError::from().
/// Assert:  both converted errors equal the expected whole PlatformPathsError, expose Some Error::source(), carry zero unconsumed single-use inputs, and downcast to the exact original WindowsPlatformPathsError.
#[test]
fn into_platform_paths_error_and_from_build_default_windows_context_and_opaque_source() {
    // Arrange
    let variants = sample_error_variants();

    for member_error in variants {
        let expected = PlatformPathsError::from_member_source(MemberSourceErrorParams {
            disposition: member_error.disposition(),
            context: PlatformPathsFailureContext {
                execution_key: None,
                member: Some(WINDOWS_PLATFORM_PATHS_MEMBER),
                principal_form: None,
                store_root: member_error.store_root(),
                failed_capability: member_error.failed_capability(),
                recovery_action: member_error.recovery_action(),
            },
            source: Box::new(member_error),
        });

        // Act
        let via_method = member_error.into_platform_paths_error();
        let via_from = PlatformPathsError::from(member_error);

        // Assert
        assert_eq!(via_method, expected);
        assert_eq!(via_from, expected);
        assert!(via_method.source().is_some());
        assert!(via_from.source().is_some());
        assert_eq!(via_method.unconsumed_single_use_count(), 0);
        assert_eq!(via_from.unconsumed_single_use_count(), 0);
        assert_eq!(
            via_method.downcast_member_source::<WindowsPlatformPathsError>(),
            Some(&member_error)
        );
        assert_eq!(
            via_from.downcast_member_source::<WindowsPlatformPathsError>(),
            Some(&member_error)
        );
    }
} // into_platform_paths_error_and_from_build_default_windows_context_and_opaque_source

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-MAP-INTO-PLATFORM-PATHS-ERROR-WITH-CONTEXT
/// Contract: into_platform_paths_error_with_context preserves caller execution_key and principal_form, pins member to Windows, failed_capability and recovery_action to self, and resolves store_root via self.store_root().or(context.store_root).
/// Arrange: a caller context carrying execution_key, Linux member (to verify pinning), EvmBytes20 principal_form, LogsAndMetrics store_root, and mismatched capability/recovery, tested against both an error with its own store_root (Config) and an error with store_root == None.
/// Act:     invoke into_platform_paths_error_with_context on both errors.
/// Assert:  both results equal their exact expected PlatformPathsError (preserving execution_key and principal_form, pinning Windows member/capability/recovery, preferring error store_root over caller store_root and falling back to caller store_root when error has None), with downcastable opaque member source.
#[test]
fn into_platform_paths_error_with_context_preserves_caller_keys_and_pins_windows_attribution() {
    // Arrange
    let caller_context =
        build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
            member: Some(Some(PlatformPathsIdentifier::Linux)),
            principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
            store_root: Some(Some(StoreRootKind::LogsAndMetrics)),
            failed_capability: Some(PlatformPathsFailedCapability::ExecutionIdempotencyGuard),
            recovery_action: Some(PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey),
            ..Default::default()
        });
    let error_with_root = WindowsPlatformPathsError::InvalidWindowsAbsolutePath {
        store_root: StoreRootKind::Config,
    };
    let error_without_root = WindowsPlatformPathsError::KnownFolderUnavailable {
        folder: WindowsKnownFolderKind::ProgramData,
        store_root: None,
        win32_error_code: Some(3),
    };
    let expected_with_root = PlatformPathsError::from_member_source(MemberSourceErrorParams {
        disposition: PlatformPathsDisposition::ValueRefusal,
        context: PlatformPathsFailureContext {
            execution_key: caller_context.execution_key,
            member: Some(WINDOWS_PLATFORM_PATHS_MEMBER),
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            store_root: Some(StoreRootKind::Config),
            failed_capability: PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            recovery_action: PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
        },
        source: Box::new(error_with_root),
    });
    let expected_without_root = PlatformPathsError::from_member_source(MemberSourceErrorParams {
        disposition: PlatformPathsDisposition::PreEffectFailure,
        context: PlatformPathsFailureContext {
            execution_key: caller_context.execution_key,
            member: Some(WINDOWS_PLATFORM_PATHS_MEMBER),
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            store_root: Some(StoreRootKind::LogsAndMetrics),
            failed_capability: PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
            recovery_action: PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
        },
        source: Box::new(error_without_root),
    });

    // Act
    let actual_with_root = error_with_root.into_platform_paths_error_with_context(caller_context);
    let actual_without_root =
        error_without_root.into_platform_paths_error_with_context(caller_context);

    // Assert
    assert_eq!(actual_with_root, expected_with_root);
    assert_eq!(
        actual_with_root.downcast_member_source::<WindowsPlatformPathsError>(),
        Some(&error_with_root)
    );
    assert_eq!(actual_with_root.unconsumed_single_use_count(), 0);

    assert_eq!(actual_without_root, expected_without_root);
    assert_eq!(
        actual_without_root.downcast_member_source::<WindowsPlatformPathsError>(),
        Some(&error_without_root)
    );
    assert_eq!(actual_without_root.unconsumed_single_use_count(), 0);
} // into_platform_paths_error_with_context_preserves_caller_keys_and_pins_windows_attribution

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-SECRET-SAFE-DISPLAY-AND-LEAF-SOURCE
/// Contract: Display on every WindowsPlatformPathsError variant writes non-empty secret-free output naming its kind, failed_capability, recovery_action, and carried canonical spellings or numeric diagnostics without filesystem paths or bypass suggestions, and Error::source() always returns None.
/// Arrange: all 10 sample WindowsPlatformPathsError variants plus a KnownFolderUnavailable variant with None optional fields.
/// Act:     format each variant via Display and inspect std::error::Error::source().
/// Assert:  every Display string contains kind().name(), failed_capability().name(), recovery_action().name(), and its variant-specific canonical spellings/numbers, contains no drive letters or backslashes or bypass wording, and Error::source() is None.
#[test]
fn display_renders_secret_free_canonical_diagnostics_and_source_is_none() {
    // Arrange
    let mut variants = sample_error_variants().to_vec();
    variants.push(WindowsPlatformPathsError::KnownFolderUnavailable {
        folder: WindowsKnownFolderKind::LocalAppData,
        store_root: None,
        win32_error_code: None,
    });

    for error in variants {
        // Act
        let rendered = error.to_string();
        let source_is_none = error.source().is_none();

        // Assert
        assert!(source_is_none);
        assert!(!rendered.is_empty());
        assert!(rendered.contains(error.kind().name()));
        assert!(rendered.contains(error.failed_capability().name()));
        assert!(rendered.contains(error.recovery_action().name()));
        if let Some(root) = error.store_root() {
            assert!(rendered.contains(root.name()));
        }
        if let Some(folder) = error.known_folder() {
            assert!(rendered.contains(folder.name()));
        }
        if let Some(transient) = error.transient_failure_class() {
            assert!(rendered.contains(transient.name()));
        }
        if let Some(code) = error.win32_error_code() {
            assert!(rendered.contains(&code.to_string()));
        }
        match error {
            WindowsPlatformPathsError::UnsupportedPathSyntax { actual_syntax } => {
                assert!(rendered.contains(actual_syntax.name()));
            }
            WindowsPlatformPathsError::UnsupportedHostArchitecture { architecture } => {
                assert!(rendered.contains(architecture.name()));
            }
            WindowsPlatformPathsError::UnsupportedPermissionScope { permission_scope }
            | WindowsPlatformPathsError::PrincipalScopeDirectoryAccessDenied {
                permission_scope,
                ..
            } => {
                assert!(rendered.contains(permission_scope.name()));
            }
            WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
                actual_bytes,
                max_allowed_bytes,
                ..
            } => {
                assert!(rendered.contains(&actual_bytes.to_string()));
                assert!(rendered.contains(&max_allowed_bytes.to_string()));
            }
            WindowsPlatformPathsError::InvalidWindowsAbsolutePath { .. }
            | WindowsPlatformPathsError::KnownFolderUnavailable { .. }
            | WindowsPlatformPathsError::TransientOsDiscoveryFailure { .. } => {}
            WindowsPlatformPathsError::CoincidentStoreRoots { second_root, .. } => {
                assert!(rendered.contains(second_root.name()));
            }
            WindowsPlatformPathsError::DiscoveryDeadlineExceeded {
                deadline_millis, ..
            } => {
                assert!(rendered.contains(&deadline_millis.to_string()));
            }
        }
        assert!(!rendered.contains("C:\\"));
        assert!(!rendered.contains('\\'));
        assert!(!rendered.contains("bypass"));
        assert!(!rendered.contains("chmod"));
    }
} // display_renders_secret_free_canonical_diagnostics_and_source_is_none
