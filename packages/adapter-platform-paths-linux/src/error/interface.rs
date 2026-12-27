//! Public interface types and fallible-return alias for [`super`] defining [`LinuxEnvironmentVariable`], [`LinuxEnvironmentVariableAdmissionError`], [`LinuxPlatformPathsErrorMappingParams`], and [`LinuxPlatformPathsError`].

use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsTransientFailureClass,
    PrincipalPermissionScope, StoreRootKind,
};
use platform_paths_port::error::PlatformPathsFailureContext;

/// Two-arm boundary admission return type for [`LinuxEnvironmentVariable`].
pub type LinuxEnvironmentVariableAdmissionReturn =
    Result<LinuxEnvironmentVariable, LinuxEnvironmentVariableAdmissionError>;

/// Wire-coded closed-set Linux environment variable identifier (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-ENV-VAR-SPELLING-AND-WIRE-CODE, BRANCH-ENV-VAR-ADMIT-NAME-VALID, BRANCH-ENV-VAR-ADMIT-WIRE-CODE-VALID
/// // Contract: LinuxEnvironmentVariable orders ALL in strictly ascending Ord and nonzero wire_code order and admits canonical snake-case names and wire codes.
/// // Arrange: LinuxEnvironmentVariable::ALL and boundary inputs for XdgConfigHome.
/// // Act: collect ALL into a BTreeSet and admit "xdg_config_home" and 2_u8 via try_from_name and try_from_wire_code.
/// // Assert: BTreeSet iteration matches ALL, spellings and wire code equal expected constants, and both admissions return XdgConfigHome.
/// use std::collections::BTreeSet;
///
/// use adapter_platform_paths_linux::error::{
///     LinuxEnvironmentVariable, LinuxEnvironmentVariableAdmissionError,
/// };
///
/// // Arrange
/// let set: BTreeSet<LinuxEnvironmentVariable> = LinuxEnvironmentVariable::ALL.into_iter().collect();
///
/// // Act
/// let ordered: Vec<LinuxEnvironmentVariable> = set.into_iter().collect();
/// let by_name = LinuxEnvironmentVariable::try_from_name("xdg_config_home")?;
/// let by_code = LinuxEnvironmentVariable::try_from_wire_code(2_u8)?;
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &LinuxEnvironmentVariable::ALL);
/// assert_eq!(by_name, LinuxEnvironmentVariable::XdgConfigHome);
/// assert_eq!(by_code, LinuxEnvironmentVariable::XdgConfigHome);
/// assert_eq!(by_name.name(), "xdg_config_home");
/// assert_eq!(by_name.env_var_name(), "XDG_CONFIG_HOME");
/// assert_eq!(by_name.wire_code(), 2_u8);
/// Ok::<(), LinuxEnvironmentVariableAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxEnvironmentVariable {
    /// POSIX user home directory variable (`"home"`, `"HOME"`, wire code `1_u8`).
    Home,
    /// XDG Base Directory configuration root variable (`"xdg_config_home"`, `"XDG_CONFIG_HOME"`, wire code `2_u8`).
    XdgConfigHome,
    /// XDG Base Directory persistent data root variable (`"xdg_data_home"`, `"XDG_DATA_HOME"`, wire code `3_u8`).
    XdgDataHome,
    /// XDG Base Directory cache root variable (`"xdg_cache_home"`, `"XDG_CACHE_HOME"`, wire code `4_u8`).
    XdgCacheHome,
    /// XDG Base Directory state root variable (`"xdg_state_home"`, `"XDG_STATE_HOME"`, wire code `5_u8`).
    XdgStateHome,
    /// XDG Base Directory runtime directory variable (`"xdg_runtime_dir"`, `"XDG_RUNTIME_DIR"`, wire code `6_u8`).
    XdgRuntimeDir,
    /// POSIX temporary directory variable (`"tmpdir"`, `"TMPDIR"`, wire code `7_u8`).
    Tmpdir,
}

/// Leaf admission error returned when boundary text or wire-code admission fails for [`LinuxEnvironmentVariable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxEnvironmentVariableAdmissionError {
    /// Boundary text matched no canonical lowercase snake-case [`LinuxEnvironmentVariable::name`] spelling.
    UnknownEnvironmentVariableName,
    /// Boundary wire code (`0_u8` or greater than `7_u8`) matched no [`LinuxEnvironmentVariable`] variant.
    OutOfRangeWireCode {
        /// Rejected out-of-range wire code byte.
        wire_code: u8,
    },
}

/// Mapping parameters for [`LinuxPlatformPathsError::into_platform_paths_error`] carrying optional caller-supplied failure context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsErrorMappingParams {
    /// Optional caller-supplied [`PlatformPathsFailureContext`] whose `execution_key`, `principal_form`, and fallback `store_root` are preserved on mapping.
    pub base_context: Option<PlatformPathsFailureContext>,
}

/// Concrete Linux adapter member error confining OS environment and path-resolution failures locally without leaking OS or vendor types (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-CLASSIFY-MISSING-ENV-VAR-FAILURE, BRANCH-MAP-ERROR-WITHOUT-BASE-CONTEXT, BRANCH-SECRET-SAFE-DISPLAY-AND-SOURCE
/// // Contract: LinuxPlatformPathsError classifies missing required environment variables as pre-effect discovery failures, maps into PlatformPathsError preserving downcastable member identity, and renders secret-free diagnostics.
/// // Arrange: MissingRequiredEnvironmentVariable for Home, HolderUserExclusive, and Config with None base_context.
/// // Act: inspect classification accessors, Display, Error::source, and map via into_platform_paths_error.
/// // Assert: disposition, capability, recovery action, store root, Display text, None Error::source, and downcasted member error match exact expected values.
/// use std::error::Error as _;
///
/// use adapter_platform_paths_linux::error::{
///     LinuxEnvironmentVariable, LinuxPlatformPathsError, LinuxPlatformPathsErrorMappingParams,
/// };
/// use platform_paths_port::declaration::{
///     PlatformPathsIdentifier, PrincipalPermissionScope, StoreRootKind,
/// };
/// use platform_paths_port::error::{
///     PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
/// };
///
/// // Arrange
/// let err = LinuxPlatformPathsError::MissingRequiredEnvironmentVariable {
///     variable: LinuxEnvironmentVariable::Home,
///     permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///     store_root: StoreRootKind::Config,
/// };
///
/// // Act
/// let rendered = err.to_string();
/// let leaf_source = err.source();
/// let mapped = err.into_platform_paths_error(LinuxPlatformPathsErrorMappingParams {
///     base_context: None,
/// });
///
/// // Assert
/// assert!(leaf_source.is_none());
/// assert!(rendered.contains("HOME"));
/// assert!(rendered.contains("os_directory_discovery_boundary"));
/// assert!(rendered.contains("retry_discovery_or_run_repair"));
/// assert_eq!(mapped.disposition(), PlatformPathsDisposition::PreEffectFailure);
/// assert_eq!(mapped.context().member, Some(PlatformPathsIdentifier::Linux));
/// assert_eq!(mapped.context().store_root, Some(StoreRootKind::Config));
/// assert_eq!(
///     mapped.context().failed_capability,
///     PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
/// );
/// assert_eq!(
///     mapped.context().recovery_action,
///     PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
/// );
/// assert_eq!(mapped.downcast_member_source::<LinuxPlatformPathsError>(), Some(&err));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxPlatformPathsError {
    /// Requested path syntax differs from [`crate::declaration::LINUX_PATH_SYNTAX`] (`SI-03`).
    UnsupportedPathSyntax {
        /// Requested path syntax rejected by the Linux adapter.
        requested_syntax: PathSyntaxKind,
    },
    /// Requested host architecture is not admitted by the active Linux member declaration (`SI-03`).
    UnsupportedHostArchitecture {
        /// Requested host CPU architecture rejected by the Linux adapter.
        requested_architecture: HostArchitectureIdentifier,
    },
    /// Required Linux environment variable is unset or empty, refusing fallback to shared or relative roots (`SI-03`, `SI-05`, `ST-02`).
    MissingRequiredEnvironmentVariable {
        /// Required Linux environment variable that was unset or empty.
        variable: LinuxEnvironmentVariable,
        /// Exclusive principal permission scope under which discovery failed.
        permission_scope: PrincipalPermissionScope,
        /// `ST-02` store root that required the missing variable.
        store_root: StoreRootKind,
    },
    /// Environment variable holds non-UTF-8 bytes, NUL bytes, or malformed POSIX path syntax (`SI-03`, `ST-02`, `XA-04`).
    InvalidEnvironmentVariableEncoding {
        /// Linux environment variable whose raw value failed UTF-8 or POSIX path admission.
        variable: LinuxEnvironmentVariable,
        /// `ST-02` store root associated with the malformed environment variable.
        store_root: StoreRootKind,
    },
    /// Resolved Linux store root is relative, contains `..` traversal segments, or contains NUL bytes (`SI-03`, `ST-02`).
    RelativeOrNonCanonicalPath {
        /// `ST-02` store root whose resolved path failed canonical absolute POSIX checks.
        store_root: StoreRootKind,
    },
    /// Resolved Linux store-root path exceeds the admitted `StoreRootPathByteLimit` (`ST-02`).
    PathExceedsByteLimit {
        /// `ST-02` store root whose resolved path exceeded the byte ceiling.
        store_root: StoreRootKind,
        /// Observed byte length of the rejected path.
        actual_bytes: usize,
        /// Admitted maximum path byte ceiling.
        max_allowed_bytes: u16,
    },
    /// Two distinct `ST-02` store roots resolved to the same canonical Linux path (`ST-02`).
    CoincidentStoreRoots {
        /// First `ST-02` store root participating in the collision.
        first_root: StoreRootKind,
        /// Second `ST-02` store root colliding with `first_root`.
        second_root: StoreRootKind,
    },
    /// Resolved Linux store root violates exclusive principal ownership or scope isolation (`SI-05`).
    PrincipalPermissionBoundaryViolation {
        /// `ST-02` store root whose directory ownership or mode violated principal isolation.
        store_root: StoreRootKind,
        /// Exclusive principal permission scope violated by the resolved directory.
        permission_scope: PrincipalPermissionScope,
    },
    /// Bounded Linux environment or directory API lookup remained transiently unavailable after exhausting the admitted retry budget (`SI-03`, `XA-04`).
    TransientOsLookupFailure {
        /// Transient OS failure class that persisted across all retry attempts.
        transient_class: PlatformPathsTransientFailureClass,
        /// Optional `ST-02` store root being discovered when the transient failure persisted.
        store_root: Option<StoreRootKind>,
        /// Total number of bounded discovery attempts exhausted.
        attempts_exhausted: u8,
    },
    /// Linux environment or directory discovery exceeded the admitted `PlatformPathsCallBounds` deadline (`SI-03`, `XA-04`).
    DiscoveryDeadlineExceeded {
        /// Admitted discovery deadline in milliseconds that was exceeded.
        deadline_millis: u64,
        /// Optional `ST-02` store root being discovered when the deadline expired.
        store_root: Option<StoreRootKind>,
    },
}
