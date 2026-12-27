//! Public static capability constants, owned declaration value object, and four-slot entrypoint types for [`super`].

use lifecycle_port::declaration::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalitySpec,
    LifecycleLockScopeAdmission, LifecycleMemberDeclaration, LifecycleMemberFinalityProfile,
    LifecyclePrimaryMutationOperation, LifecyclePrincipalWidthAdmission,
    LifecyclePrivilegeScopeAdmission,
};

use crate::settings::{LaunchdDomainTarget, LaunchdLifecycleSettings};

/// Full static macOS `launchd` privilege-scope admission (`SystemElevated` and `UserPersistent`).
pub const LAUNCHD_DEFAULT_PRIVILEGE_SCOPE_ADMISSION: LifecyclePrivilegeScopeAdmission =
    LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent;

/// Full static macOS `launchd` single-instance lock-scope admission (`MachineSingleInstance` and `UserPrincipalSingleInstance`).
pub const LAUNCHD_DEFAULT_LOCK_SCOPE_ADMISSION: LifecycleLockScopeAdmission =
    LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance;

/// Principal identifier width admission for macOS `launchd` (`EvmBytes20` and `ProtocolBytes64`).
pub const LAUNCHD_PRINCIPAL_WIDTH_ADMISSION: LifecyclePrincipalWidthAdmission =
    LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64;

/// Primary finality specification for macOS `launchd` (`Compensable`, `MayFollowOwnEffectAfterAdmission`, `DeduplicatedByServiceState`).
pub const LAUNCHD_PRIMARY_FINALITY_SPEC: LifecycleFinalitySpec =
    LifecycleFinalitySpec::Compensable {
        refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
        default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
    };

/// Member finality profile for macOS `launchd` (`Compensable` and `Resumable` with [`LAUNCHD_PRIMARY_FINALITY_SPEC`]).
pub const LAUNCHD_MEMBER_FINALITY_PROFILE: LifecycleMemberFinalityProfile =
    LifecycleMemberFinalityProfile::CompensableAndResumable {
        primary_finality: LAUNCHD_PRIMARY_FINALITY_SPEC,
    };

/// Primary mutating operations that may repeat after an unacknowledged crash under `launchd` (`RestartService`).
pub const LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS: [LifecyclePrimaryMutationOperation; 1] =
    [LifecyclePrimaryMutationOperation::RestartService];

/// Owned macOS `launchd` member declaration pairing validated domain/scope projections with [`LifecycleMemberDeclaration`].
///
/// Constructed infallibly via [`LaunchdLifecycleDeclaration::from_validated`] or
/// [`LaunchdLifecycleDeclaration::static_capability`].
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-STATIC-CAPABILITY
/// // Contract: LaunchdLifecycleDeclaration::static_capability constructs the full macOS launchd declaration infallibly.
/// // Arrange: no runtime settings required.
/// // Act: call LaunchdLifecycleDeclaration::static_capability and project domain, privilege, lock, and member declaration.
/// // Assert: exposes SystemDaemonAndUserAgent, full privilege and lock admissions, Launchd on MacOs, and zero inner family selections.
/// use adapter_lifecycle_launchd::declaration::{
///     LAUNCHD_DEFAULT_LOCK_SCOPE_ADMISSION, LAUNCHD_DEFAULT_PRIVILEGE_SCOPE_ADMISSION,
///     LaunchdLifecycleDeclaration,
/// };
/// use adapter_lifecycle_launchd::settings::{
///     LAUNCHD_HOST_PLATFORM, LAUNCHD_MEMBER_IDENTIFIER, LaunchdDomainTarget,
/// };
///
/// // Arrange
/// // (no runtime settings required for static capability)
///
/// // Act
/// let declaration = LaunchdLifecycleDeclaration::static_capability();
///
/// // Assert
/// assert_eq!(
///     declaration.domain_target(),
///     LaunchdDomainTarget::SystemDaemonAndUserAgent
/// );
/// assert_eq!(
///     declaration.privilege_scope_admission(),
///     LAUNCHD_DEFAULT_PRIVILEGE_SCOPE_ADMISSION
/// );
/// assert_eq!(
///     declaration.lock_scope_admission(),
///     LAUNCHD_DEFAULT_LOCK_SCOPE_ADMISSION
/// );
/// assert_eq!(
///     declaration.member_declaration().identifier(),
///     LAUNCHD_MEMBER_IDENTIFIER
/// );
/// assert_eq!(
///     declaration.member_declaration().host_platform(),
///     LAUNCHD_HOST_PLATFORM
/// );
/// assert!(!declaration.member_declaration().has_inner_family_selections());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdLifecycleDeclaration {
    pub(super) domain_target: LaunchdDomainTarget,
    pub(super) privilege_scope_admission: LifecyclePrivilegeScopeAdmission,
    pub(super) lock_scope_admission: LifecycleLockScopeAdmission,
    pub(super) member_declaration: LifecycleMemberDeclaration,
}

/// Fieldless dependency slot for [`super::declare_launchd_lifecycle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareLaunchdLifecycleDeps {}

/// Fieldless parameter slot for [`super::declare_launchd_lifecycle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareLaunchdLifecycleParams {}

/// Trusted validated-settings payload slot for [`super::declare_launchd_lifecycle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareLaunchdLifecyclePayload<'a> {
    /// Validated macOS `launchd` adapter settings narrowed at pre-fold configuration intake.
    pub settings: &'a LaunchdLifecycleSettings,
}

/// Infallible direct return type for [`super::declare_launchd_lifecycle`].
pub type DeclareLaunchdLifecycleReturn = LifecycleMemberDeclaration;

/// Higher-ranked function pointer alias for [`super::declare_launchd_lifecycle`].
pub type DeclareLaunchdLifecycleFn = for<'a> fn(
    &DeclareLaunchdLifecycleDeps,
    DeclareLaunchdLifecycleParams,
    DeclareLaunchdLifecyclePayload<'a>,
) -> DeclareLaunchdLifecycleReturn;
