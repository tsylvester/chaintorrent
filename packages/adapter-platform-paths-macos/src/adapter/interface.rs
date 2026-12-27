//! Public constants, validated adapter constructor parameters, and concrete [`MacosPlatformPathsAdapter`] boundary class for [`super`].

#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicU8;

use platform_paths_port::declaration::PlatformPathsMemberDeclaration;
#[cfg(any(test, feature = "test-support"))]
use platform_paths_port::declaration::{PlatformPathsTransientFailureClass, StoreRootKind};

#[cfg(any(test, feature = "test-support"))]
use crate::error::{MacosDirectorySourceKind, MacosPlatformPathsError};
use crate::settings::MacosPlatformPathsSettings;

/// Explicit `tracing` target used by every macOS platform-paths adapter span and structured event (`RO-04`, `RO-05@v2`).
pub const MACOS_PLATFORM_PATHS_TRACING_TARGET: &str = "adapter_platform_paths_macos::adapter";

/// Deterministic `64`-bit FNV-1a offset basis used to derive compact `8`-hex-character principal tags under tight `StoreRootPathByteLimit` ceilings (`SI-05`, `ST-02`).
pub const MACOS_COMPACT_SLUG_FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;

/// Deterministic `64`-bit FNV-1a prime used with `u64::wrapping_mul` to derive compact `8`-hex-character principal tags (`SI-05`, `ST-02`).
pub const MACOS_COMPACT_SLUG_FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

/// Pre-validated post-fold constructor parameters for [`MacosPlatformPathsAdapter::from_validated`] (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedMacosPlatformPathsAdapterParams {
    /// Pre-fold validated macOS platform-paths settings from [`crate::settings`].
    pub settings: MacosPlatformPathsSettings,
}

/// Private macOS host-directory probe confining Darwin environment lookups in production and deterministic fault injection under `test-support`.
pub(super) enum MacosHostDirectoryProbe {
    /// Production live Darwin host environment and directory resolver.
    Live,
    /// Deterministic healthy macOS directory layout runnable on any CI host OS (`Linux`, `macOS`, `Windows`).
    #[cfg(any(test, feature = "test-support"))]
    DeterministicHealthy {
        /// Deterministic POSIX home directory backing ordinary-user `Library` roots.
        home_dir: String,
        /// Optional deterministic POSIX temporary directory backing `StoreRootKind::Temporary`.
        tmp_dir: Option<String>,
    },
    /// Deterministic static macOS member refusal or pre-effect failure fixture.
    #[cfg(any(test, feature = "test-support"))]
    StaticError(MacosPlatformPathsError),
    /// Deterministic non-exclusive permission-scope refusal bound to the incoming `permission_scope`.
    #[cfg(any(test, feature = "test-support"))]
    NonExclusiveScope {
        /// `ST-02` store root attributed to the permission-scope refusal.
        store_root: StoreRootKind,
    },
    /// Deterministic missing macOS base-directory failure bound to the incoming `permission_scope`.
    #[cfg(any(test, feature = "test-support"))]
    MissingBaseDir {
        /// Closed macOS directory source reported as absent.
        source: MacosDirectorySourceKind,
    },
    /// Deterministic oversized-path fixture exceeding `params.plan_parameters.path_byte_limit()` for `store_root`.
    #[cfg(any(test, feature = "test-support"))]
    OversizedRoot {
        /// `ST-02` store root forced over the admitted path-byte limit.
        store_root: StoreRootKind,
    },
    /// Deterministic coinciding-root fixture returning identical canonical paths for `Config` and `PlaintextCas`.
    #[cfg(any(test, feature = "test-support"))]
    CoincidingBaseDirs,
    /// Deterministic non-completing lookup triggering `tokio::time::timeout` deadline exhaustion.
    #[cfg(any(test, feature = "test-support"))]
    PendingForever {
        /// Closed macOS directory source whose lookup exceeds `deadline_millis`.
        source: MacosDirectorySourceKind,
    },
    /// Deterministic lock-free transient-failure countdown recovering to healthy macOS base directories once exhausted.
    #[cfg(any(test, feature = "test-support"))]
    TransientCountdown {
        /// Closed macOS directory source experiencing transient failures.
        source: MacosDirectorySourceKind,
        /// Closed transient failure class emitted while `remaining_failures > 0`.
        failure_class: PlatformPathsTransientFailureClass,
        /// Remaining transient failures before succeeding deterministically.
        remaining_failures: AtomicU8,
        /// Deterministic POSIX home directory returned once transient failures clear.
        home_dir: String,
        /// Optional deterministic POSIX temporary directory returned once transient failures clear.
        tmp_dir: Option<String>,
    },
}

/// Concrete macOS Application Support, Caches, Logs, and Temporary boundary adapter implementing [`platform_paths_port::port::IPlatformPathsPort`] (`SI-03`, `SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-MACOS-ADAPTER-FROM-VALIDATED-AND-INSPECT
/// // Contract: MacosPlatformPathsAdapter::from_validated projects Macos/PosixAbsolute declaration state infallibly, exposes immutable accessors, renders path-free Debug, and registers as PlatformPathsRegisteredMember.
/// // Arrange: Validated MacosPlatformPathsSettings carrying a custom override path.
/// // Act: Construct MacosPlatformPathsAdapter::from_validated, inspect member/declaration/call_bounds/Debug, and convert via into_registered_member.
/// // Assert: member() is Macos, declaration().path_syntax() is PosixAbsolute, Debug omits the raw override path while naming the overridden root key, and into_registered_member preserves Macos.
/// use std::collections::{BTreeMap, BTreeSet};
///
/// use adapter_platform_paths_macos::adapter::{
///     MacosPlatformPathsAdapter, ValidatedMacosPlatformPathsAdapterParams,
/// };
/// use adapter_platform_paths_macos::settings::{
///     DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_PATH_BYTES,
///     MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, MacosPlatformPathsSettings,
///     MacosPlatformPathsSettingsConstructorParams,
/// };
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier,
///     StoreRootKind,
/// };
///
/// // Arrange
/// let secret_like_path = "/Users/private-holder/Library/Application Support/ChainTorrent/cfg";
/// let mut overrides = BTreeMap::new();
/// overrides.insert(StoreRootKind::Config, secret_like_path.to_owned());
/// let settings = MacosPlatformPathsSettings::try_new(MacosPlatformPathsSettingsConstructorParams {
///     schema_version: MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
///     max_path_bytes: DEFAULT_MACOS_MAX_PATH_BYTES,
///     call_bounds: PlatformPathsCallBoundsConstructorParams {
///         deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
///         max_retry_attempts: 0,
///         retry_base_backoff_millis: 0,
///         retryable_transient_failures: BTreeSet::new(),
///     },
///     store_root_overrides: overrides,
/// })?;
///
/// // Act
/// let adapter = MacosPlatformPathsAdapter::from_validated(
///     ValidatedMacosPlatformPathsAdapterParams {
///         settings: settings.clone(),
///     },
/// );
/// let debug_rendered = format!("{adapter:?}");
/// let member = adapter.member();
/// let syntax = adapter.declaration().path_syntax();
/// let deadline = adapter.call_bounds().deadline_millis();
/// let registered = adapter.into_registered_member();
///
/// // Assert
/// assert_eq!(member, PlatformPathsIdentifier::Macos);
/// assert_eq!(syntax, PathSyntaxKind::PosixAbsolute);
/// assert_eq!(deadline, DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS);
/// assert!(!debug_rendered.contains(secret_like_path));
/// assert!(debug_rendered.contains("Config"));
/// assert_eq!(registered.member(), PlatformPathsIdentifier::Macos);
/// # Ok::<(), adapter_platform_paths_macos::settings::MacosPlatformPathsSettingsError>(())
/// ```
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-MACOS-DISCOVER-PRE-DECODE-INPUT-SLOT-REFUSAL
/// // Contract: IPlatformPathsPort::discover refuses a WindowsAbsolute HostTarget input slot ahead of receipt decoding or host lookup with ValueRefusal and ReceiptFormRefusal(Input(HostTarget)).
/// // Arrange: MacosPlatformPathsAdapter::from_validated, a PosixAbsolute plan, and a HostTargetProduct carrying WindowsAbsolute.
/// // Act: Invoke IPlatformPathsPort::discover on a single-threaded Tokio runtime.
/// // Assert: Returns Err(PlatformPathsError) with ValueRefusal, Macos member attribution, zero unconsumed single-use wrappers, and ReceiptFormRefusal for Input(HostTarget).
/// use std::collections::BTreeSet;
///
/// use adapter_platform_paths_macos::adapter::{
///     MacosPlatformPathsAdapter, ValidatedMacosPlatformPathsAdapterParams,
/// };
/// use adapter_platform_paths_macos::settings::{
///     DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, MacosPlatformPathsSettings,
///     ValidatedMacosPlatformPathsSettingsNoOverridesParams,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use platform_paths_port::declaration::{
///     HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsCallBounds,
///     PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier, PlatformPathsInputSlot,
///     PlatformPathsPlanParameters, PlatformPathsPlanParametersConstructorParams,
///     PlatformPathsSlot, PrincipalPermissionScope, StoreRootPathByteLimit,
/// };
/// use platform_paths_port::error::{PlatformPathsDisposition, PlatformPathsRefusalDetail};
/// use platform_paths_port::port::{
///     HostTargetProduct, HostTargetProductConstructorParams, HostTargetView, IPlatformPathsPort,
///     PlatformPathsDiscoveryInput, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
///     PlatformPathsPortPayload,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let call_bounds = PlatformPathsCallBounds::try_new(PlatformPathsCallBoundsConstructorParams {
///     deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
///     max_retry_attempts: 0,
///     retry_base_backoff_millis: 0,
///     retryable_transient_failures: BTreeSet::new(),
/// })?;
/// let settings = MacosPlatformPathsSettings::from_validated_no_overrides(
///     ValidatedMacosPlatformPathsSettingsNoOverridesParams {
///         path_byte_limit: StoreRootPathByteLimit::max_limit(),
///         call_bounds,
///     },
/// );
/// let adapter = MacosPlatformPathsAdapter::from_validated(
///     ValidatedMacosPlatformPathsAdapterParams { settings },
/// );
/// let plan_parameters = PlatformPathsPlanParameters::try_new(
///     PlatformPathsPlanParametersConstructorParams {
///         target_path_syntax: PathSyntaxKind::PosixAbsolute,
///         target_architecture: HostArchitectureIdentifier::Aarch64,
///         permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///         max_path_bytes: 512,
///     },
/// )?;
/// let execution_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1,
///     },
/// )?;
/// let holder_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let windows_host_view = HostTargetView {
///     path_syntax: PathSyntaxKind::WindowsAbsolute,
///     architecture: HostArchitectureIdentifier::Aarch64,
///     permission_scope: PrincipalPermissionScope::HolderUserExclusive,
/// };
/// let host_target = HostTargetProduct::try_new(HostTargetProductConstructorParams {
///     form_descriptor: windows_host_view.form_descriptor(),
///     view: windows_host_view,
/// })?;
/// let payload = PlatformPathsPortPayload {
///     execution_key,
///     envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
///         holder_principal,
///         host_target,
///     }),
/// };
///
/// // Act
/// let runtime = tokio::runtime::Builder::new_current_thread()
///     .enable_time()
///     .build()?;
/// let error = runtime
///     .block_on(adapter.discover(PlatformPathsPortParams { plan_parameters }, payload))
///     .unwrap_err();
///
/// // Assert
/// assert_eq!(error.disposition(), PlatformPathsDisposition::ValueRefusal);
/// assert_eq!(error.context().member, Some(PlatformPathsIdentifier::Macos));
/// assert_eq!(error.unconsumed_single_use_count(), 0);
/// assert_eq!(
///     error.refusal_detail(),
///     Some(&PlatformPathsRefusalDetail::ReceiptFormRefusal {
///         expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct MacosPlatformPathsAdapter {
    pub(super) settings: MacosPlatformPathsSettings,
    pub(super) declaration: PlatformPathsMemberDeclaration,
    pub(super) probe: MacosHostDirectoryProbe,
}
