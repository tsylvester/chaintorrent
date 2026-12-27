//! Public interface surface for [`super`] defining Linux telemetry constants, compact-slug FNV-1a parameters, adapter construction parameters, [`LinuxPlatformPathsAdapter`], and `test-support` deterministic Linux environment fixture types.

#[cfg(any(test, feature = "test-support"))]
use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicU8;

use platform_paths_port::declaration::PlatformPathsMemberDeclaration;
#[cfg(any(test, feature = "test-support"))]
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsTransientFailureClass, StoreRootKind,
};

#[cfg(any(test, feature = "test-support"))]
use crate::error::LinuxEnvironmentVariable;
use crate::settings::LinuxPlatformPathsSettings;

/// Direct `tracing` target for all spans and structured outcome/bound events emitted by [`super`] (`RO-04`, `RO-05@v2`).
pub const LINUX_PLATFORM_PATHS_TELEMETRY_TARGET: &str = "adapter_platform_paths_linux::adapter";

/// Direct `tracing` span name wrapping every `IPlatformPathsPort::discover` invocation on [`LinuxPlatformPathsAdapter`] (`RO-04`, `RO-05@v2`).
pub const LINUX_PLATFORM_PATHS_DISCOVER_SPAN: &str = "platform_paths.discover";

/// Deterministic `64`-bit FNV-1a offset basis folding `(principal_form.wire_code(), principal_bytes)` into compact `8`-hex-character tags under tight `StoreRootPathByteLimit` ceilings (`SI-03`, `SI-05`, `ST-02`).
pub const LINUX_COMPACT_SLUG_FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;

/// Deterministic `64`-bit FNV-1a prime used with `u64::wrapping_mul` for compact `8`-hex-character principal tags (`SI-03`, `SI-05`, `ST-02`).
pub const LINUX_COMPACT_SLUG_FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

/// Validated construction parameters for [`LinuxPlatformPathsAdapter::from_validated`] (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxPlatformPathsAdapterParams {
    /// Already-admitted Linux platform-paths settings from [`crate::settings`].
    pub settings: LinuxPlatformPathsSettings,
}

/// Deterministic Linux host-boundary fault injection for hermetic `test-support` verification (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxTestHostFault {
    /// Simulates a Linux host probe refusing an unsupported path syntax.
    UnsupportedPathSyntax {
        /// Unsupported [`PathSyntaxKind`] reported by the host probe.
        requested_syntax: PathSyntaxKind,
    },
    /// Simulates a Linux host probe refusing an unsupported CPU architecture.
    UnsupportedHostArchitecture {
        /// Unsupported [`HostArchitectureIdentifier`] reported by the host probe.
        requested_architecture: HostArchitectureIdentifier,
    },
    /// Simulates a Linux host probe detecting a non-exclusive principal permission boundary on `store_root`.
    PrincipalPermissionBoundaryViolation {
        /// Offending `ST-02` [`StoreRootKind`].
        store_root: StoreRootKind,
    },
    /// Simulates two distinct `ST-02` store roots resolving to coinciding host paths so the coincidence detector refuses them fail-closed.
    CoincidentStoreRoots {
        /// First coinciding [`StoreRootKind`] (`first_root < second_root`).
        first_root: StoreRootKind,
        /// Second coinciding [`StoreRootKind`].
        second_root: StoreRootKind,
    },
    /// Simulates a countdown of transient OS lookup failures transitioning to healthy once `remaining_failures` reaches `0`.
    TransientFailure {
        /// Transient failure class emitted on each failing attempt.
        transient_class: PlatformPathsTransientFailureClass,
        /// Optional attributed `ST-02` store root.
        store_root: Option<StoreRootKind>,
        /// Number of consecutive failing lookup attempts before recovery.
        remaining_failures: u8,
    },
    /// Simulates a bounded OS lookup delay in milliseconds to verify `tokio::time::timeout` deadline enforcement under paused time.
    DelayMillis {
        /// Simulated delay duration in milliseconds.
        delay_millis: u64,
        /// Optional attributed `ST-02` store root.
        store_root: Option<StoreRootKind>,
    },
}

/// Hermetic in-memory Linux environment snapshot consumed solely behind `#[cfg(any(test, feature = "test-support"))]` without mutating process-global environment variables.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxTestEnvironmentSnapshot {
    /// Raw byte values keyed by [`LinuxEnvironmentVariable`] (admitting both valid UTF-8 and intentionally invalid non-UTF-8 test bytes).
    pub variables: BTreeMap<LinuxEnvironmentVariable, Vec<u8>>,
    /// Optional deterministic host-boundary fault injected ahead of or during Linux path resolution.
    pub fault: Option<LinuxTestHostFault>,
}

/// Private lock-free test-environment backend state holding immutable environment bytes and an atomic transient-failure countdown.
#[cfg(any(test, feature = "test-support"))]
pub(super) struct LinuxTestEnvironmentBackendState {
    pub(super) variables: BTreeMap<LinuxEnvironmentVariable, Vec<u8>>,
    pub(super) fault: Option<LinuxTestHostFault>,
    pub(super) remaining_transient_failures: AtomicU8,
}

/// Private Linux environment-lookup backend confining `std::env::var_os` and `std::ffi::OsString` strictly inside private implementation modules.
pub(super) enum LinuxEnvironmentBackend {
    /// Production host OS environment lookup via `std::env::var_os`.
    HostOs,
    /// Deterministic in-memory environment fixture available solely in `test` and `test-support` builds.
    #[cfg(any(test, feature = "test-support"))]
    TestEnv(LinuxTestEnvironmentBackendState),
}

/// Linux XDG/FHS operating-system process-boundary `IPlatformPathsPort` adapter resolving distinct principal-exclusive store roots across all six `ST-02` directories (`SI-03`, `SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-ADAPTER-FROM-VALIDATED-AND-INSPECT
/// // Contract: LinuxPlatformPathsAdapter::from_validated projects the Linux declaration infallibly, exposes immutable accessors and secret-free Debug, and coerces into Arc<dyn IPlatformPathsPort> and PlatformPathsRegisteredMember.
/// // Arrange: admitted LinuxPlatformPathsSettings from minimal versioned JSON wrapped in LinuxPlatformPathsAdapterParams.
/// // Act: construct LinuxPlatformPathsAdapter via from_validated, inspect member(), settings(), declaration(), Debug, and convert via into_registered_member().
/// // Assert: member() is Linux, settings() matches the admitted settings, declaration() binds Linux/PosixAbsolute, Debug renders struct metadata, and into_registered_member() preserves Linux.
/// use adapter_platform_paths_linux::adapter::{
///     LinuxPlatformPathsAdapter, LinuxPlatformPathsAdapterParams,
/// };
/// use adapter_platform_paths_linux::settings::{
///     AdmitLinuxPlatformPathsSettingsBytesDeps, AdmitLinuxPlatformPathsSettingsBytesParams,
///     LinuxPlatformPathsSettingsError, admit_linux_platform_paths_settings_bytes,
/// };
/// use platform_paths_port::declaration::{PathSyntaxKind, PlatformPathsIdentifier};
///
/// // Arrange
/// let settings = admit_linux_platform_paths_settings_bytes(
///     &AdmitLinuxPlatformPathsSettingsBytesDeps {},
///     AdmitLinuxPlatformPathsSettingsBytesParams {},
///     br#"{"schema_version":1}"#,
/// )?;
/// let adapter = LinuxPlatformPathsAdapter::from_validated(LinuxPlatformPathsAdapterParams {
///     settings: settings.clone(),
/// });
///
/// // Act
/// let member = adapter.member();
/// let exposed_settings = adapter.settings().clone();
/// let path_syntax = adapter.declaration().path_syntax();
/// let rendered_debug = format!("{adapter:?}");
/// let registered = adapter.into_registered_member();
///
/// // Assert
/// assert_eq!(member, PlatformPathsIdentifier::Linux);
/// assert_eq!(exposed_settings, settings);
/// assert_eq!(path_syntax, PathSyntaxKind::PosixAbsolute);
/// assert!(rendered_debug.contains("LinuxPlatformPathsAdapter"));
/// assert_eq!(registered.member(), PlatformPathsIdentifier::Linux);
/// Ok::<(), LinuxPlatformPathsSettingsError>(())
/// ```
pub struct LinuxPlatformPathsAdapter {
    /// Admitted Linux settings governing call bounds, path-byte limit, and explicit overrides.
    pub(super) settings: LinuxPlatformPathsSettings,
    /// Infallibly projected Linux member declaration from [`crate::declaration`].
    pub(super) declaration: PlatformPathsMemberDeclaration,
    /// Private host-environment lookup backend.
    pub(super) env_backend: LinuxEnvironmentBackend,
}
