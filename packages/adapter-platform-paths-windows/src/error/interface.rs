//! Public interface types for [`super`]: closed Windows KnownFolders and error-kind identifiers and uniquely owned [`WindowsPlatformPathsError`].

use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsTransientFailureClass,
    PrincipalPermissionScope, StoreRootKind,
};

/// Closed identifier naming the Windows KnownFolders base root queried by the adapter (`SI-03`, `SI-05`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-KNOWN-FOLDER-LOCAL-APP-DATA-SCOPE, BRANCH-KNOWN-FOLDER-PROGRAM-DATA-SCOPE
/// // Contract: WindowsKnownFolderKind maps each KnownFolders root to its canonical snake-case spelling, nonzero wire code, and exclusive PrincipalPermissionScope.
/// // Arrange: LocalAppData and ProgramData variants of WindowsKnownFolderKind.
/// // Act: inspect name(), wire_code(), and permission_scope() on both variants.
/// // Assert: spellings, wire codes, and exclusive permission scopes match the declared Windows contract.
/// use adapter_platform_paths_windows::error::WindowsKnownFolderKind;
/// use platform_paths_port::declaration::PrincipalPermissionScope;
///
/// // Arrange
/// let local_app_data = WindowsKnownFolderKind::LocalAppData;
/// let program_data = WindowsKnownFolderKind::ProgramData;
///
/// // Act
/// let local_scope = local_app_data.permission_scope();
/// let program_scope = program_data.permission_scope();
///
/// // Assert
/// assert_eq!(local_app_data.name(), "local_app_data");
/// assert_eq!(local_app_data.wire_code(), 1_u8);
/// assert_eq!(local_scope, PrincipalPermissionScope::HolderUserExclusive);
/// assert_eq!(program_data.name(), "program_data");
/// assert_eq!(program_data.wire_code(), 2_u8);
/// assert_eq!(
///     program_scope,
///     PrincipalPermissionScope::ServicePrincipalExclusive
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsKnownFolderKind {
    /// Per-user `FOLDERID_LocalAppData` base root (`local_app_data`).
    LocalAppData,
    /// Machine-service `FOLDERID_ProgramData` base root (`program_data`).
    ProgramData,
}

/// Closed canonical classification identifier for [`WindowsPlatformPathsError`] diagnostics and `tracing` outcome events (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// // Contract: WindowsPlatformPathsErrorKind::ALL lists all 10 kinds in strictly ascending Ord and wire_code order with canonical snake-case spellings.
/// // Arrange: WindowsPlatformPathsErrorKind::ALL.
/// // Act: inspect count, first/last spellings, and wire codes.
/// // Assert: ALL has 10 variants ordered from UnsupportedPathSyntax (1) to DiscoveryDeadlineExceeded (10).
/// use adapter_platform_paths_windows::error::WindowsPlatformPathsErrorKind;
///
/// // Arrange
/// let all = WindowsPlatformPathsErrorKind::ALL;
///
/// // Act
/// let first = all[0];
/// let last = all[all.len() - 1];
///
/// // Assert
/// assert_eq!(all.len(), 10);
/// assert_eq!(first, WindowsPlatformPathsErrorKind::UnsupportedPathSyntax);
/// assert_eq!(first.name(), "unsupported_path_syntax");
/// assert_eq!(first.wire_code(), 1_u8);
/// assert_eq!(last, WindowsPlatformPathsErrorKind::DiscoveryDeadlineExceeded);
/// assert_eq!(last.name(), "discovery_deadline_exceeded");
/// assert_eq!(last.wire_code(), 10_u8);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsPlatformPathsErrorKind {
    /// Requested path syntax does not match `WindowsAbsolute` (`unsupported_path_syntax`).
    UnsupportedPathSyntax,
    /// Requested host CPU architecture is unsupported (`unsupported_host_architecture`).
    UnsupportedHostArchitecture,
    /// Requested permission scope is outside admitted exclusive Windows scopes (`unsupported_permission_scope`).
    UnsupportedPermissionScope,
    /// Win32 KnownFolders lookup or principal ACL check denied exclusive access (`principal_scope_directory_access_denied`).
    PrincipalScopeDirectoryAccessDenied,
    /// Resolved default or override path exceeds the admitted byte limit (`resolved_path_exceeds_byte_limit`).
    ResolvedPathExceedsByteLimit,
    /// Resolved base or override path violates drive-letter `WindowsAbsolute` syntax (`invalid_windows_absolute_path`).
    InvalidWindowsAbsolutePath,
    /// Two `ST-02` store roots coincide after Windows ASCII case-folding and separator normalization (`coincident_store_roots`).
    CoincidentStoreRoots,
    /// Permanent Win32 KnownFolders lookup failure or unmapped folder result (`known_folder_unavailable`).
    KnownFolderUnavailable,
    /// Transient Win32 environment or KnownFolders API failure after retry budget exhaustion (`transient_os_discovery_failure`).
    TransientOsDiscoveryFailure,
    /// Bounded per-call discovery deadline elapsed before completion (`discovery_deadline_exceeded`).
    DiscoveryDeadlineExceeded,
}

/// Uniquely owned, thread-safe concrete member error confining Win32 KnownFolders and Windows path-resolution failures locally (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-CLASSIFY-OS-DISCOVERY-FAILURE, BRANCH-MAP-INTO-PLATFORM-PATHS-ERROR-DEFAULT-CONTEXT, BRANCH-SECRET-SAFE-DISPLAY-AND-LEAF-SOURCE
/// // Contract: WindowsPlatformPathsError maps into PlatformPathsError carrying itself unchanged as a downcastable opaque member source and renders secret-free Display naming capability and recovery action.
/// // Arrange: a KnownFolderUnavailable error for LocalAppData and StoreRootKind::Config with Win32 code 2.
/// // Act: render Display, verify leaf Error::source() is None, and convert into PlatformPathsError via From.
/// // Assert: Display names capability and recovery action, PlatformPathsError carries Windows member attribution, PreEffectFailure disposition, zero unconsumed single-use inputs, and downcasts back to the exact WindowsPlatformPathsError.
/// use std::error::Error as _;
///
/// use adapter_platform_paths_windows::error::{
///     WindowsKnownFolderKind, WindowsPlatformPathsError,
/// };
/// use platform_paths_port::declaration::{PlatformPathsIdentifier, StoreRootKind};
/// use platform_paths_port::error::{
///     PlatformPathsDisposition, PlatformPathsError, PlatformPathsFailedCapability,
///     PlatformPathsRecoveryAction,
/// };
///
/// // Arrange
/// let member_error = WindowsPlatformPathsError::KnownFolderUnavailable {
///     folder: WindowsKnownFolderKind::LocalAppData,
///     store_root: Some(StoreRootKind::Config),
///     win32_error_code: Some(2),
/// };
///
/// // Act
/// let rendered = member_error.to_string();
/// let leaf_source_is_none = member_error.source().is_none();
/// let family_error = PlatformPathsError::from(member_error);
///
/// // Assert
/// assert!(rendered.contains("known_folder_unavailable"));
/// assert!(rendered.contains("os_directory_discovery_boundary"));
/// assert!(rendered.contains("retry_discovery_or_run_repair"));
/// assert!(leaf_source_is_none);
/// assert_eq!(family_error.disposition(), PlatformPathsDisposition::PreEffectFailure);
/// assert_eq!(family_error.context().member, Some(PlatformPathsIdentifier::Windows));
/// assert_eq!(family_error.context().store_root, Some(StoreRootKind::Config));
/// assert_eq!(
///     family_error.context().failed_capability,
///     PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
/// );
/// assert_eq!(
///     family_error.context().recovery_action,
///     PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
/// );
/// assert_eq!(family_error.unconsumed_single_use_count(), 0);
/// assert_eq!(
///     family_error.downcast_member_source::<WindowsPlatformPathsError>(),
///     Some(&member_error)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsPlatformPathsError {
    /// Requested path syntax does not match `WINDOWS_PLATFORM_PATHS_PATH_SYNTAX` (`PathSyntaxKind::WindowsAbsolute`).
    UnsupportedPathSyntax {
        /// Requested path syntax that was refused.
        actual_syntax: PathSyntaxKind,
    },
    /// Requested host architecture is unsupported by the Windows adapter.
    UnsupportedHostArchitecture {
        /// Requested host CPU architecture that was refused.
        architecture: HostArchitectureIdentifier,
    },
    /// Requested permission scope is outside admitted exclusive Windows scopes.
    UnsupportedPermissionScope {
        /// Requested principal permission scope that was refused.
        permission_scope: PrincipalPermissionScope,
    },
    /// Win32 KnownFolders lookup or principal ACL check refused exclusive access for the target principal.
    PrincipalScopeDirectoryAccessDenied {
        /// Windows KnownFolders root whose exclusive access check failed.
        folder: WindowsKnownFolderKind,
        /// Target exclusive principal permission scope that was denied.
        permission_scope: PrincipalPermissionScope,
        /// Optional `ST-02` store root associated with the failure.
        store_root: Option<StoreRootKind>,
        /// Optional numeric Win32 error code (without raw OS strings or handles).
        win32_error_code: Option<u32>,
    },
    /// Resolved default or override path exceeds the admitted `StoreRootPathByteLimit`.
    ResolvedPathExceedsByteLimit {
        /// `ST-02` store root whose resolved path exceeded the byte limit.
        store_root: StoreRootKind,
        /// Measured UTF-8 byte length of the resolved path.
        actual_bytes: usize,
        /// Maximum admitted byte length from `StoreRootPathByteLimit`.
        max_allowed_bytes: u16,
    },
    /// Resolved base or override path violates drive-letter `WindowsAbsolute` syntax.
    InvalidWindowsAbsolutePath {
        /// `ST-02` store root whose resolved path failed Windows-absolute syntax validation.
        store_root: StoreRootKind,
    },
    /// Two `ST-02` store roots coincide after Windows ASCII case-folding and separator normalization.
    CoincidentStoreRoots {
        /// First `ST-02` store root in the coinciding pair.
        first_root: StoreRootKind,
        /// Second `ST-02` store root in the coinciding pair.
        second_root: StoreRootKind,
    },
    /// Permanent Win32 KnownFolders lookup failure or unmapped folder result.
    KnownFolderUnavailable {
        /// Windows KnownFolders root that was unavailable.
        folder: WindowsKnownFolderKind,
        /// Optional `ST-02` store root associated with the lookup.
        store_root: Option<StoreRootKind>,
        /// Optional numeric Win32 error code.
        win32_error_code: Option<u32>,
    },
    /// Transient Win32 environment or KnownFolders API failure after retry budget exhaustion.
    TransientOsDiscoveryFailure {
        /// Transient failure class exhausted across bounded retries.
        transient_class: PlatformPathsTransientFailureClass,
        /// Windows KnownFolders root queried during the failed lookup.
        folder: WindowsKnownFolderKind,
        /// Optional `ST-02` store root associated with the lookup.
        store_root: Option<StoreRootKind>,
        /// Optional numeric Win32 error code.
        win32_error_code: Option<u32>,
    },
    /// Bounded per-call discovery deadline elapsed before Windows directory discovery completed.
    DiscoveryDeadlineExceeded {
        /// Configured bounded discovery deadline in milliseconds.
        deadline_millis: u64,
        /// Optional `ST-02` store root being resolved when the deadline elapsed.
        store_root: Option<StoreRootKind>,
    },
}
