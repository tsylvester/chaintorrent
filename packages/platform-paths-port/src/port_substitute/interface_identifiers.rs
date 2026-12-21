//! Constants, wire-coded closed-set identifiers, syntax-aligned layout selection, explicit service states, and substitute error types for [`super`].

use std::num::NonZeroU8;

use crate::declaration::{
    PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsTransientFailureClass,
    PrincipalPermissionScope, StoreRootKind,
};

/// Maximum [`super::PlatformPathsSubstituteCallRecord`] entries retained in [`super::PlatformPathsPortSubstitute`]'s bounded in-memory history (`64`).
pub const MAX_SUBSTITUTE_RECORDED_CALLS: usize = 64;

/// Bounded raw UTF-8 byte ceiling per entry in `repointed_store_roots` (`8_192`, equal to `2 * MAX_STORE_ROOT_PATH_BYTES`).
pub const MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES: usize = 8_192;

/// Deterministic `64`-bit FNV-1a offset basis used to derive compact `8`-hex-character principal tags under tight `StoreRootPathByteLimit` ceilings.
pub const SUBSTITUTE_COMPACT_SLUG_FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;

/// Deterministic `64`-bit FNV-1a prime used with `u64::wrapping_mul` to derive compact `8`-hex-character principal tags.
pub const SUBSTITUTE_COMPACT_SLUG_FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalSubstituteIdentifierAdmissionReturn<T> =
    Result<T, PlatformPathsSubstituteError>;

/// Closed domain identifier typing unknown-spelling and out-of-range wire-code refusals across [`super`] without storing domain names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsSubstituteDomain {
    /// Domain for [`PlatformPathsSubstituteDomain`] (`substitute_domain`).
    SubstituteDomain,
    /// Domain for [`PlatformPathsSubstituteLayoutProfile`] (`layout_profile`).
    LayoutProfile,
    /// Domain for [`PosixSubstituteLayoutKind`] (`posix_layout_kind`).
    PosixLayoutKind,
    /// Domain for [`WindowsSubstituteLayoutKind`] (`windows_layout_kind`).
    WindowsLayoutKind,
    /// Domain for [`PlatformPathsOuterRefusalScenario`] (`outer_refusal_scenario`).
    OuterRefusalScenario,
    /// Domain for [`PlatformPathsPortVerificationMode`] (`port_verification_mode`).
    PortVerificationMode,
    /// Domain for [`PlatformPathsPortContractStage`] (`port_contract_stage`).
    PortContractStage,
}

/// Two-arm boundary admission return alias for [`PlatformPathsSubstituteDomain`].
pub type PlatformPathsSubstituteDomainAdmissionReturn =
    Result<PlatformPathsSubstituteDomain, PlatformPathsSubstituteError>;

/// Closed OS directory layout profile synthesized by [`super::PlatformPathsPortSubstitute`] (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-ADMIT-NAME-VALID, BRANCH-ADMIT-WIRE-CODE-VALID, BRANCH-LAYOUT-PROFILE-SYNTAX-AND-SELECTION
/// // Contract: PlatformPathsSubstituteLayoutProfile exposes canonical names, nonzero wire codes, total boundary admissions, and exact PathSyntaxKind alignment.
/// // Arrange: PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare alongside independent boundary inputs "windows_unc_profile_share" and 4_u8.
/// // Act: inspect name(), wire_code(), path_syntax(), and admit via try_from_name and try_from_wire_code.
/// // Assert: name() is "windows_unc_profile_share", wire_code() is 4_u8, path_syntax() is WindowsAbsolute, and both admissions return Ok(WindowsUncProfileShare).
/// use platform_paths_port::declaration::PathSyntaxKind;
/// use platform_paths_port::port_substitute::{
///     PlatformPathsSubstituteError, PlatformPathsSubstituteLayoutProfile,
/// };
///
/// // Arrange
/// let profile = PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare;
///
/// // Act
/// let name = profile.name();
/// let code = profile.wire_code();
/// let syntax = profile.path_syntax();
/// let by_name = PlatformPathsSubstituteLayoutProfile::try_from_name("windows_unc_profile_share")?;
/// let by_code = PlatformPathsSubstituteLayoutProfile::try_from_wire_code(4_u8)?;
///
/// // Assert
/// assert_eq!(name, "windows_unc_profile_share");
/// assert_eq!(code, 4_u8);
/// assert_eq!(syntax, PathSyntaxKind::WindowsAbsolute);
/// assert_eq!(by_name, PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare);
/// assert_eq!(by_code, PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare);
/// Ok::<(), PlatformPathsSubstituteError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsSubstituteLayoutProfile {
    /// Linux XDG/FHS POSIX directory layout (`linux_xdg_fhs`, wire code `1_u8`).
    LinuxXdgFhs,
    /// macOS `Library` POSIX directory layout (`macos_library`, wire code `2_u8`).
    MacosLibrary,
    /// Windows drive-letter Known Folders layout (`windows_drive_known_folders`, wire code `3_u8`).
    WindowsDriveKnownFolders,
    /// Windows UNC profile-share layout (`windows_unc_profile_share`, wire code `4_u8`).
    WindowsUncProfileShare,
}

/// Two-arm boundary admission return alias for [`PlatformPathsSubstituteLayoutProfile`].
pub type PlatformPathsSubstituteLayoutProfileAdmissionReturn =
    Result<PlatformPathsSubstituteLayoutProfile, PlatformPathsSubstituteError>;

/// Closed POSIX-aligned layout selector subset guaranteeing [`PathSyntaxKind::PosixAbsolute`] alignment by construction (`SI-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PosixSubstituteLayoutKind {
    /// Linux XDG/FHS layout (`linux_xdg_fhs`, wire code `1_u8`).
    LinuxXdgFhs,
    /// macOS `Library` layout (`macos_library`, wire code `2_u8`).
    MacosLibrary,
}

/// Two-arm boundary admission return alias for [`PosixSubstituteLayoutKind`].
pub type PosixSubstituteLayoutKindAdmissionReturn =
    Result<PosixSubstituteLayoutKind, PlatformPathsSubstituteError>;

/// Closed Windows-aligned layout selector subset guaranteeing [`PathSyntaxKind::WindowsAbsolute`] alignment by construction (`SI-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsSubstituteLayoutKind {
    /// Windows drive-letter Known Folders layout (`windows_drive_known_folders`, wire code `1_u8`).
    WindowsDriveKnownFolders,
    /// Windows UNC profile-share layout (`windows_unc_profile_share`, wire code `2_u8`).
    WindowsUncProfileShare,
}

/// Two-arm boundary admission return alias for [`WindowsSubstituteLayoutKind`].
pub type WindowsSubstituteLayoutKindAdmissionReturn =
    Result<WindowsSubstituteLayoutKind, PlatformPathsSubstituteError>;

/// Closed outer-edge host refusal scenario exercised by [`super::run_platform_paths_port_contract`] (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-OUTER-SCENARIO-EXPECTED-ERROR-METADATA
/// // Contract: PlatformPathsOuterRefusalScenario maps each outer-edge refusal scenario to its exact pre-effect disposition, failed capability, and safe recovery action.
/// // Arrange: PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible and DiscoveryDeadlineElapsed.
/// // Act: inspect expected_disposition(), expected_failed_capability(), and expected_recovery_action() on both scenarios.
/// // Assert: PrincipalProfileInaccessible maps to (ValueRefusal, HolderPrincipalScope, VerifyHolderPrincipalPermissions) and DiscoveryDeadlineElapsed maps to (PreEffectFailure, OsDirectoryDiscoveryBoundary, RetryDiscoveryOrRunRepair).
/// use platform_paths_port::error::{
///     PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
///     PreEffectPlatformPathsDisposition,
/// };
/// use platform_paths_port::port_substitute::PlatformPathsOuterRefusalScenario;
///
/// // Arrange
/// let profile_scenario = PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible;
/// let deadline_scenario = PlatformPathsOuterRefusalScenario::DiscoveryDeadlineElapsed;
///
/// // Act
/// let profile_tuple = (
///     profile_scenario.expected_disposition(),
///     profile_scenario.expected_failed_capability(),
///     profile_scenario.expected_recovery_action(),
/// );
/// let deadline_tuple = (
///     deadline_scenario.expected_disposition(),
///     deadline_scenario.expected_failed_capability(),
///     deadline_scenario.expected_recovery_action(),
/// );
///
/// // Assert
/// assert_eq!(
///     profile_tuple,
///     (
///         PreEffectPlatformPathsDisposition::ValueRefusal,
///         PlatformPathsFailedCapability::HolderPrincipalScope,
///         PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
///     )
/// );
/// assert_eq!(
///     deadline_tuple,
///     (
///         PreEffectPlatformPathsDisposition::PreEffectFailure,
///         PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
///         PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
///     )
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsOuterRefusalScenario {
    /// Host operating system or platform is unsupported (`host_platform_unsupported`, wire code `1_u8`).
    HostPlatformUnsupported,
    /// Holder principal profile or directory permissions are inaccessible (`principal_profile_inaccessible`, wire code `2_u8`).
    PrincipalProfileInaccessible,
    /// Host environment store-root directory setting is invalid (`host_environment_root_invalid`, wire code `3_u8`).
    HostEnvironmentRootInvalid,
    /// Host returned coinciding or malformed `ST-02` store roots (`coinciding_or_malformed_host_roots`, wire code `4_u8`).
    CoincidingOrMalformedHostRoots,
    /// Bounded OS directory discovery deadline elapsed (`discovery_deadline_elapsed`, wire code `5_u8`).
    DiscoveryDeadlineElapsed,
    /// OS directory discovery API is unavailable (`os_directory_api_unavailable`, wire code `6_u8`).
    OsDirectoryApiUnavailable,
}

/// Two-arm boundary admission return alias for [`PlatformPathsOuterRefusalScenario`].
pub type PlatformPathsOuterRefusalScenarioAdmissionReturn =
    Result<PlatformPathsOuterRefusalScenario, PlatformPathsSubstituteError>;

/// Closed verification mode controlling fixture completeness in [`super::run_platform_paths_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsPortVerificationMode {
    /// Complete deterministic verification requiring all six outer-refusal fixtures and `Some(transient_recovery_port)` (`complete_deterministic`, wire code `1_u8`).
    CompleteDeterministic,
    /// Out-of-band live host verification running healthy producer/consumer/repeatability/isolation checks plus any supplied fault fixtures (`live_host_environment`, wire code `2_u8`).
    LiveHostEnvironment,
}

/// Two-arm boundary admission return alias for [`PlatformPathsPortVerificationMode`].
pub type PlatformPathsPortVerificationModeAdmissionReturn =
    Result<PlatformPathsPortVerificationMode, PlatformPathsSubstituteError>;

/// Closed verification stage identifier attributing violations inside [`super::run_platform_paths_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsPortContractStage {
    /// Deterministic fixture completeness check (`fixture_completeness`, wire code `1_u8`).
    FixtureCompleteness,
    /// Delegated `run_platform_paths_producer_contract` check (`producer_contract`, wire code `2_u8`).
    ProducerContract,
    /// Delegated `run_platform_paths_consumer_contract` check (`consumer_contract`, wire code `3_u8`).
    ConsumerContract,
    /// Read-only crash-repetition determinism check (`crash_repetition_determinism`, wire code `4_u8`).
    CrashRepetitionDeterminism,
    /// Holder-principal and permission-scope isolation check (`principal_and_scope_isolation`, wire code `5_u8`).
    PrincipalAndScopeIsolation,
    /// Outer-edge host refusal fidelity check (`outer_edge_refusal_fidelity`, wire code `6_u8`).
    OuterEdgeRefusalFidelity,
    /// Bounded transient retry recovery check (`transient_retry_recovery`, wire code `7_u8`).
    TransientRetryRecovery,
}

/// Two-arm boundary admission return alias for [`PlatformPathsPortContractStage`].
pub type PlatformPathsPortContractStageAdmissionReturn =
    Result<PlatformPathsPortContractStage, PlatformPathsSubstituteError>;

/// Syntax-aligned layout selector pairing one POSIX layout and one Windows layout for infallible [`super::PlatformPathsPortSubstitute::from_validated`] construction (`SI-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsSubstituteLayoutSelection {
    /// Layout profile selected when the member declaration declares [`PathSyntaxKind::PosixAbsolute`].
    pub posix_layout: PosixSubstituteLayoutKind,
    /// Layout profile selected when the member declaration declares [`PathSyntaxKind::WindowsAbsolute`].
    pub windows_layout: WindowsSubstituteLayoutKind,
}

/// Explicit initial and mutable host-boundary service state for [`super::PlatformPathsPortSubstitute`] (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsSubstituteServiceState {
    /// Healthy host-boundary state synthesizing all six `ST-02` store-root directory trees.
    Healthy,
    /// Non-zero countdown of transient host failures transitioning to [`Self::Healthy`] once exhausted.
    TransientFailures {
        /// Transient failure class emitted on each failing attempt.
        failure_class: PlatformPathsTransientFailureClass,
        /// Strictly positive remaining transient failures (zero is unrepresentable).
        remaining_failures: NonZeroU8,
    },
    /// Outer-edge refusal state indicating an unsupported host platform (`SI-03`).
    HostPlatformUnsupported,
    /// Outer-edge refusal state indicating an inaccessible holder principal profile (`SI-05`).
    PrincipalProfileInaccessible,
    /// Outer-edge refusal state indicating an invalid host environment override for `store_root` (`ST-02`).
    HostEnvironmentRootInvalid {
        /// Specific `ST-02` store root whose host environment variable or configuration is invalid.
        store_root: StoreRootKind,
    },
    /// Outer-edge pre-effect failure state indicating per-call discovery deadline exhaustion.
    DiscoveryDeadlineElapsed,
    /// Outer-edge pre-effect failure state indicating OS directory query API unavailability.
    OsDirectoryApiUnavailable,
}

/// Secret-free, uniquely owned opaque member error carried unchanged inside [`crate::error::PlatformPathsError`] on substitute host-boundary failures (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsSubstituteMemberError {
    /// Host platform was unsupported by `member` (`SI-03`).
    HostPlatformUnsupported {
        /// Selected OS platform-paths family member identifier.
        member: PlatformPathsIdentifier,
    },
    /// Holder principal profile was inaccessible for `permission_scope` on `member` (`SI-05`).
    PrincipalProfileInaccessible {
        /// Selected OS platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Principal-exclusive permission scope requested for the holder profile.
        permission_scope: PrincipalPermissionScope,
    },
    /// Host environment root setting for `store_root` was invalid on `member` (`ST-02`).
    HostEnvironmentRootInvalid {
        /// Selected OS platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Offending `ST-02` store-root kind.
        store_root: StoreRootKind,
    },
    /// Per-call discovery deadline (`deadline_millis`) elapsed on `member`.
    DiscoveryDeadlineElapsed {
        /// Selected OS platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Configured per-call deadline in milliseconds from `PlatformPathsCallBounds`.
        deadline_millis: u64,
    },
    /// OS directory discovery API was unavailable on `member`.
    OsDirectoryApiUnavailable {
        /// Selected OS platform-paths family member identifier.
        member: PlatformPathsIdentifier,
    },
    /// Bounded transient discovery retries exhausted or unpermitted for `failure_class` after `attempts_made` attempts on `member`.
    TransientDiscoveryExhausted {
        /// Selected OS platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Transient failure class encountered during discovery.
        failure_class: PlatformPathsTransientFailureClass,
        /// Total host-lookup attempts executed before returning the pre-effect failure.
        attempts_made: u8,
    },
}

/// Secret-free, uniquely owned configuration and boundary admission error across [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsSubstituteError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedIdentifierName {
        /// Closed-set identifier domain whose text admission failed.
        domain: PlatformPathsSubstituteDomain,
    },
    /// Boundary wire code (`0_u8` or above the domain maximum) matched no variant in `domain`.
    OutOfRangeWireCode {
        /// Closed-set identifier domain whose wire-code admission failed.
        domain: PlatformPathsSubstituteDomain,
        /// Rejected out-of-range wire code byte.
        wire_code: u8,
    },
    /// Layout profile path syntax disagreed with the member declaration's [`PathSyntaxKind`] (`SI-03`).
    LayoutProfilePathSyntaxMismatch {
        /// Path syntax declared by [`crate::declaration::PlatformPathsMemberDeclaration`].
        declared_path_syntax: PathSyntaxKind,
        /// Conflicting path syntax implied by [`PlatformPathsSubstituteLayoutProfile`].
        profile_path_syntax: PathSyntaxKind,
    },
    /// A repointed store-root path override exceeded [`MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES`].
    RepointedPathOverrideExceedsCeiling {
        /// Lowest-ordered offending `ST-02` store-root kind.
        store_root: StoreRootKind,
        /// Actual UTF-8 byte length of the rejected override string.
        actual_bytes: usize,
        /// Declared raw override byte ceiling ([`MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES`]).
        max_bytes: usize,
    },
    /// `try_contract_deps_for_profile` was given [`crate::declaration::PlatformPathsCallBounds`] with zero retry budget or empty retryable transient failures.
    ZeroRetryBudgetForTransientRecoveryContract,
}
