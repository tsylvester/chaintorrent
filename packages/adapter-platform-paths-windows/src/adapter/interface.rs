//! Public interface surface for [`super`]: instrumentation and layout constants, constructor parameter structs, [`WindowsPlatformPathsAdapter`], and `test-support` deterministic fixture types.

#[cfg(any(test, feature = "test-support"))]
use std::collections::VecDeque;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Mutex;

use platform_paths_port::declaration::PlatformPathsMemberDeclaration;
#[cfg(any(test, feature = "test-support"))]
use platform_paths_port::declaration::PlatformPathsTransientFailureClass;

#[cfg(any(test, feature = "test-support"))]
use crate::error::WindowsPlatformPathsError;
use crate::settings::WindowsPlatformPathsSettings;

/// Direct `tracing` span and event target asserted in `#[cfg(test)]` through `telemetry_capture::capture::arm` (`RO-04`, `RO-05@v2`).
pub const WINDOWS_PLATFORM_PATHS_TRACING_TARGET: &str = "adapter_platform_paths_windows::adapter";

/// Span name wrapping every `IPlatformPathsPort::discover` invocation (`RO-04`, `RO-05@v2`).
pub const WINDOWS_PLATFORM_PATHS_DISCOVER_SPAN_NAME: &str = "platform_paths_windows.discover";

/// Windows application subdirectory placed beneath `LocalAppData` or `ProgramData` ahead of the principal-exclusive slug (`SI-03`, `SI-05`, `ST-02`).
pub const WINDOWS_PLATFORM_PATHS_APP_DIR_NAME: &str = "ChainTorrent";

/// Deterministic `64`-bit FNV-1a offset basis folding principal identity into an `8`-hex-character compact tag under tight `StoreRootPathByteLimit` ceilings (`SI-05`, `ST-02`).
pub const WINDOWS_COMPACT_SLUG_FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;

/// Deterministic `64`-bit FNV-1a prime folding principal identity into an `8`-hex-character compact tag under tight `StoreRootPathByteLimit` ceilings (`SI-05`, `ST-02`).
pub const WINDOWS_COMPACT_SLUG_FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

/// Validated constructor parameters for [`WindowsPlatformPathsAdapter::from_validated`] (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsPlatformPathsAdapterConstructorParams {
    /// Pre-fold admitted Windows platform-paths settings carrying validated `StoreRootPathByteLimit`, `PlatformPathsCallBounds`, and pairwise non-coincident/non-overlapping overrides.
    pub settings: WindowsPlatformPathsSettings,
}

/// Deterministic Windows KnownFolders lookup outcome used by `#[cfg(any(test, feature = "test-support"))]` fixtures without mutating process-global environment variables.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsKnownFolderLookupOutcome {
    /// Host KnownFolders lookup returned a raw base directory path string.
    ResolvedPath(String),
    /// Host KnownFolders lookup encountered a transient OS environment or Win32 API failure.
    TransientFailure {
        /// Classified transient failure kind evaluated against `call_bounds.retryable_transient_failures()`.
        transient_class: PlatformPathsTransientFailureClass,
        /// Optional numeric Win32 error code (without raw OS strings or handles).
        win32_error_code: Option<u32>,
    },
    /// Host KnownFolders lookup encountered a permanent OS, host, or ACL failure.
    PermanentFailure(WindowsPlatformPathsError),
    /// Host KnownFolders lookup remains pending until cancelled by `tokio::time::timeout` or caller drop.
    PendingUntilCancelled,
}

/// Parameters constructing a deterministic [`WindowsPlatformPathsAdapter`] fixture behind `#[cfg(any(test, feature = "test-support"))]`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeterministicWindowsAdapterParams {
    /// Pre-fold admitted Windows platform-paths settings.
    pub settings: WindowsPlatformPathsSettings,
    /// Ordered sequence of lookup outcomes popped on consecutive KnownFolders queries ahead of the per-folder default outcomes.
    pub scripted_outcomes: Vec<WindowsKnownFolderLookupOutcome>,
    /// Default lookup outcome for `WindowsKnownFolderKind::LocalAppData` once `scripted_outcomes` is exhausted.
    pub local_app_data_outcome: WindowsKnownFolderLookupOutcome,
    /// Default lookup outcome for `WindowsKnownFolderKind::ProgramData` once `scripted_outcomes` is exhausted.
    pub program_data_outcome: WindowsKnownFolderLookupOutcome,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) struct DeterministicWindowsKnownFolderBackend {
    pub(super) scripted_outcomes: Mutex<VecDeque<WindowsKnownFolderLookupOutcome>>,
    pub(super) local_app_data_outcome: WindowsKnownFolderLookupOutcome,
    pub(super) program_data_outcome: WindowsKnownFolderLookupOutcome,
}

pub(super) enum WindowsKnownFolderBackend {
    LiveOsKnownFolderEnv,
    #[cfg(any(test, feature = "test-support"))]
    DeterministicFixture(DeterministicWindowsKnownFolderBackend),
}

/// Dynamically dispatchable `Send`-future `IPlatformPathsPort` adapter for `PlatformPathsIdentifier::Windows` resolving distinct principal-exclusive Windows KnownFolders layouts across all six `ST-02` store roots (`SI-03`, `SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-ADAPTER-FROM-VALIDATED-AND-INSPECT
/// // Contract: WindowsPlatformPathsAdapter::from_validated constructs a Windows IPlatformPathsPort adapter infallibly, exposes settings/declaration/call_bounds accessors, renders secret-free Debug without raw override paths, and registers into PlatformPathsRegisteredMember.
/// // Arrange: admitted WindowsPlatformPathsSettings carrying a Config override path.
/// // Act: construct WindowsPlatformPathsAdapter::from_validated, inspect accessors and Debug output, and convert into PlatformPathsRegisteredMember.
/// // Assert: member is Windows, declaration max_supported_path_bytes matches settings, has_inner_family_selections is false, Debug omits raw override path strings, and registered member matches Windows.
/// use std::collections::{BTreeMap, BTreeSet};
///
/// use adapter_platform_paths_windows::adapter::{
///     WindowsPlatformPathsAdapter, WindowsPlatformPathsAdapterConstructorParams,
/// };
/// use adapter_platform_paths_windows::settings::{
///     WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsPlatformPathsSettings,
///     WindowsPlatformPathsSettingsConstructorParams, WindowsPlatformPathsSettingsError,
/// };
/// use platform_paths_port::declaration::{
///     PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier, StoreRootKind,
/// };
///
/// // Arrange
/// let secret_override = String::from(r"D:\PrivateHolder\ConfigRoot");
/// let mut overrides = BTreeMap::new();
/// overrides.insert(StoreRootKind::Config, secret_override.clone());
/// let settings = WindowsPlatformPathsSettings::try_new(
///     WindowsPlatformPathsSettingsConstructorParams {
///         schema_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
///         max_path_bytes: 512,
///         call_bounds: PlatformPathsCallBoundsConstructorParams {
///             deadline_millis: 1_500,
///             max_retry_attempts: 0,
///             retry_base_backoff_millis: 0,
///             retryable_transient_failures: BTreeSet::new(),
///         },
///         store_root_overrides: overrides,
///     },
/// )?;
///
/// // Act
/// let adapter = WindowsPlatformPathsAdapter::from_validated(
///     WindowsPlatformPathsAdapterConstructorParams {
///         settings: settings.clone(),
///     },
/// );
/// let debug_rendered = format!("{adapter:?}");
/// let registered = adapter.into_registered_member();
///
/// // Assert
/// assert_eq!(registered.member(), PlatformPathsIdentifier::Windows);
/// assert_eq!(registered.declaration().max_supported_path_bytes(), settings.path_byte_limit());
/// assert!(!registered.declaration().has_inner_family_selections());
/// assert!(debug_rendered.contains("WindowsPlatformPathsAdapter"));
/// assert!(!debug_rendered.contains(&secret_override));
/// Ok::<(), WindowsPlatformPathsSettingsError>(())
/// ```
pub struct WindowsPlatformPathsAdapter {
    pub(super) settings: WindowsPlatformPathsSettings,
    pub(super) declaration: PlatformPathsMemberDeclaration,
    pub(super) backend: WindowsKnownFolderBackend,
}
