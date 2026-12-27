//! Public closed-set macOS directory source identifier and thread-safe uniquely owned member error for [`super`].

use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsDeclarationError,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootKind,
    StoreRootPathByteLimit,
};
use platform_paths_port::port::PlatformPathsPortProductError;

/// Closed-set macOS directory source identifier typing missing-directory, transient-lookup, and deadline failures without holding OS environment names or raw paths as text (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-MACOS-SOURCE-CLOSED-SET-ORDER, BRANCH-MACOS-SOURCE-SPELLING-AND-WIRE-CODE
/// // Contract: MacosDirectorySourceKind::ALL is ordered in strictly ascending derived Ord and nonzero wire_code (1..=6) with distinct canonical lowercase snake-case spellings.
/// // Arrange: Collect MacosDirectorySourceKind::ALL into a BTreeSet.
/// // Act: Compare ALL against BTreeSet iteration order and inspect name() and wire_code() on boundary variants.
/// // Assert: Ordering matches identically and HomeEnvironment/ServicePrincipalRootDirectory carry canonical names and wire codes 1 and 6.
/// use std::collections::BTreeSet;
///
/// use adapter_platform_paths_macos::error::MacosDirectorySourceKind;
///
/// // Arrange
/// let ordered: Vec<MacosDirectorySourceKind> = MacosDirectorySourceKind::ALL
///     .into_iter()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Act
/// let first_name = MacosDirectorySourceKind::HomeEnvironment.name();
/// let first_code = MacosDirectorySourceKind::HomeEnvironment.wire_code();
/// let last_name = MacosDirectorySourceKind::ServicePrincipalRootDirectory.name();
/// let last_code = MacosDirectorySourceKind::ServicePrincipalRootDirectory.wire_code();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &MacosDirectorySourceKind::ALL);
/// assert_eq!(first_name, "home_environment");
/// assert_eq!(first_code, 1_u8);
/// assert_eq!(last_name, "service_principal_root_directory");
/// assert_eq!(last_code, 6_u8);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosDirectorySourceKind {
    /// `HOME` environment lookup for ordinary-user macOS Library roots (`home_environment`, `1_u8`).
    HomeEnvironment,
    /// macOS Application Support directory backing durable config, plaintext CAS, ciphertext, and job store roots (`application_support_directory`, `2_u8`).
    ApplicationSupportDirectory,
    /// macOS Caches directory backing repointable cache and ephemeral store roots (`caches_directory`, `3_u8`).
    CachesDirectory,
    /// macOS Logs directory backing `StoreRootKind::LogsAndMetrics` (`logs_directory`, `4_u8`).
    LogsDirectory,
    /// macOS per-user or service temporary directory backing `StoreRootKind::Temporary` (`temporary_directory`, `5_u8`).
    TemporaryDirectory,
    /// macOS local-service root directory backing `PrincipalPermissionScope::ServicePrincipalExclusive` (`service_principal_root_directory`, `6_u8`).
    ServicePrincipalRootDirectory,
}

/// Thread-safe, uniquely owned, vendor-free, secret-free member error confining macOS directory and environment failures locally and mapping into [`platform_paths_port::error::PlatformPathsError`] (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-CLASSIFY-PRE-EFFECT-OS-DISCOVERY-FAILURE, BRANCH-INTO-FAMILY-ERROR-MEMBER-SOURCE, BRANCH-DISPLAY-SECRET-FREE-AND-SOURCE
/// // Contract: TransientOsDiscoveryFailure classifies as a retryable PreEffectFailure under OsDirectoryDiscoveryBoundary and converts into PlatformPathsError preserving Macos attribution and downcastable concrete error.
/// // Arrange: Construct TransientOsDiscoveryFailure for ApplicationSupportDirectory and ProductErrorToFamilyErrorParams.
/// // Act: Inspect classification accessors, format Display, check Error::source, and convert via into_platform_paths_error.
/// // Assert: Disposition is PreEffectFailure, retryable is true with OsEnvironmentLookupBusy, Display names macos/capability/recovery, Error::source is None, and PlatformPathsError downcasts to the exact MacosPlatformPathsError.
/// use std::error::Error as _;
///
/// use adapter_platform_paths_macos::error::{MacosDirectorySourceKind, MacosPlatformPathsError};
/// use platform_paths_port::declaration::{
///     PlatformPathsIdentifier, PlatformPathsTransientFailureClass,
/// };
/// use platform_paths_port::error::{
///     PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
/// };
/// use platform_paths_port::port::ProductErrorToFamilyErrorParams;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let error = MacosPlatformPathsError::TransientOsDiscoveryFailure {
///     source: MacosDirectorySourceKind::ApplicationSupportDirectory,
///     failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
///     attempts_made: 2,
/// };
/// let params = ProductErrorToFamilyErrorParams {
///     execution_key: None,
///     member: None,
///     principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
/// };
///
/// // Act
/// let disposition = error.disposition();
/// let capability = error.failed_capability();
/// let recovery = error.recovery_action();
/// let retryable = error.is_retryable();
/// let transient = error.transient_failure_class();
/// let rendered = error.to_string();
/// let has_source = error.source().is_some();
/// let family_error = error.clone().into_platform_paths_error(params);
///
/// // Assert
/// assert_eq!(disposition, PlatformPathsDisposition::PreEffectFailure);
/// assert_eq!(
///     capability,
///     PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
/// );
/// assert_eq!(
///     recovery,
///     PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
/// );
/// assert!(retryable);
/// assert_eq!(
///     transient,
///     Some(PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy)
/// );
/// assert!(rendered.contains("macos"));
/// assert!(rendered.contains("os_directory_discovery_boundary"));
/// assert!(rendered.contains("retry_discovery_or_run_repair"));
/// assert!(!has_source);
/// assert_eq!(
///     family_error.context().member,
///     Some(PlatformPathsIdentifier::Macos)
/// );
/// assert_eq!(
///     family_error.downcast_member_source::<MacosPlatformPathsError>(),
///     Some(&error)
/// );
/// ```
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-FROM-UPSTREAM-ERRORS, BRANCH-CLASSIFY-PORT-PRODUCT-REFUSAL, BRANCH-INTO-FAMILY-ERROR-PORT-PRODUCT
/// // Contract: PortProduct outer slot-form mismatches wrap via From, classify as ValueRefusal under HolderPrincipalScope, and delegate into PlatformPathsError preserving ReceiptFormRefusal and Macos attribution.
/// // Arrange: Construct HolderPrincipalSlotFormMismatch wrapped via MacosPlatformPathsError::from.
/// // Act: Inspect classification and convert via into_platform_paths_error with member overridden to None.
/// // Assert: PlatformPathsError carries Macos member attribution and ReceiptFormRefusal for Input(HolderPrincipal).
/// use adapter_platform_paths_macos::error::MacosPlatformPathsError;
/// use platform_paths_port::declaration::{
///     PlatformPathsIdentifier, PlatformPathsInputSlot, PlatformPathsSlot,
/// };
/// use platform_paths_port::error::{
///     PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRefusalDetail,
/// };
/// use platform_paths_port::port::{
///     PlatformPathsPortProductError, ProductErrorToFamilyErrorParams,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let product_error = PlatformPathsPortProductError::HolderPrincipalSlotFormMismatch {
///     expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///     actual_form: PrincipalIdFormDescriptor::EvmBytes20,
/// };
/// let error = MacosPlatformPathsError::from(product_error);
/// let params = ProductErrorToFamilyErrorParams {
///     execution_key: None,
///     member: None,
///     principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
/// };
///
/// // Act
/// let capability = error.failed_capability();
/// let family_error = error.into_platform_paths_error(params);
///
/// // Assert
/// assert_eq!(
///     capability,
///     PlatformPathsFailedCapability::HolderPrincipalScope
/// );
/// assert_eq!(
///     family_error.disposition(),
///     PlatformPathsDisposition::ValueRefusal
/// );
/// assert_eq!(
///     family_error.context().member,
///     Some(PlatformPathsIdentifier::Macos)
/// );
/// assert_eq!(
///     family_error.refusal_detail(),
///     Some(&PlatformPathsRefusalDetail::ReceiptFormRefusal {
///         expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
///     })
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacosPlatformPathsError {
    /// Runtime host operating system is not macOS (`SI-03`).
    UnsupportedHostOperatingSystem,
    /// Requested or detected host CPU architecture is outside macOS supported architectures (`SI-03`).
    UnsupportedHostArchitecture {
        /// Unsupported host CPU architecture identifier.
        architecture: HostArchitectureIdentifier,
    },
    /// Requested path syntax differs from `MACOS_PLATFORM_PATHS_SYNTAX` (`PathSyntaxKind::PosixAbsolute`) (`SI-03`, `ST-02`).
    UnsupportedPathSyntax {
        /// Non-POSIX path syntax requested or supplied.
        actual_syntax: PathSyntaxKind,
    },
    /// Resolved macOS store-root directory cannot satisfy exclusive access for `permission_scope` (`SI-05`).
    NonExclusivePermissionScope {
        /// `ST-02` store root whose directory failed exclusive permission verification.
        store_root: StoreRootKind,
        /// Required principal-exclusive permission scope.
        permission_scope: PrincipalPermissionScope,
    },
    /// Resolved macOS store-root path byte length exceeds the admitted [`StoreRootPathByteLimit`] (`ST-02`).
    StoreRootPathExceedsLimit {
        /// `ST-02` store root whose resolved path exceeded `max_path_bytes`.
        store_root: StoreRootKind,
        /// Actual UTF-8 byte length of the resolved path.
        actual_bytes: usize,
        /// Admitted maximum store-root path byte limit.
        max_path_bytes: StoreRootPathByteLimit,
    },
    /// Two of the six macOS `ST-02` store roots coincide or nest as ancestor and descendant (`ST-02`).
    CoincidingStoreRoots {
        /// First coinciding `ST-02` store root.
        left_root: StoreRootKind,
        /// Second coinciding `ST-02` store root.
        right_root: StoreRootKind,
    },
    /// Required macOS environment or system base directory is absent or unresolvable for `permission_scope` (`SI-03`, `SI-05`, `XA-04`).
    MissingMacosBaseDirectory {
        /// Closed macOS directory source whose lookup yielded no base directory.
        source: MacosDirectorySourceKind,
        /// Required principal-exclusive permission scope.
        permission_scope: PrincipalPermissionScope,
    },
    /// Transient macOS lookup or directory API failure persisted after bounded retry attempts (`SI-03`, `XA-04`).
    TransientOsDiscoveryFailure {
        /// Closed macOS directory source that experienced transient lookup failures.
        source: MacosDirectorySourceKind,
        /// Closed transient failure class eligible for bounded retry.
        failure_class: PlatformPathsTransientFailureClass,
        /// Number of bounded lookup attempts executed before failing.
        attempts_made: u8,
    },
    /// macOS directory discovery exceeded the admitted per-call deadline ceiling (`SI-03`, `XA-04`).
    DiscoveryDeadlineExceeded {
        /// Closed macOS directory source whose discovery exceeded the deadline.
        source: MacosDirectorySourceKind,
        /// Admitted per-call deadline ceiling in milliseconds.
        deadline_millis: u64,
    },
    /// Propagated declaration validation refusal from [`platform_paths_port::declaration`] (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
    Declaration(PlatformPathsDeclarationError),
    /// Propagated product, receipt-decode, non-coincidence, or execution-scope refusal from [`platform_paths_port::port`] (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
    PortProduct(PlatformPathsPortProductError),
}
