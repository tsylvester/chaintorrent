//! Public constants, owned declaration wrapper, and four-slot standalone declaration signature types for [`super`].

use lifecycle_port::declaration::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalitySpec,
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScopeAdmission,
    LifecycleMemberDeclaration, LifecycleMemberFinalityProfile, LifecyclePrimaryMutationOperation,
    LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScopeAdmission,
};

use crate::settings::{
    SYSTEMD_LIFECYCLE_HOST_PLATFORM, SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER, SystemdLifecycleSettings,
};

/// Fixed Linux `systemd` family member identifier (`LifecycleIdentifier::Systemd`, `SI-06@v2`, `IC-03@v2`).
pub const SYSTEMD_DECLARATION_IDENTIFIER: LifecycleIdentifier = SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER;

/// Fixed Linux host platform (`LifecycleHostPlatform::Linux`, `SI-06@v2`, `IC-03@v2`).
pub const SYSTEMD_DECLARATION_HOST_PLATFORM: LifecycleHostPlatform =
    SYSTEMD_LIFECYCLE_HOST_PLATFORM;

/// Full static privilege-scope capability covering both `SystemElevated` and `UserPersistent` (`SI-06@v2`).
pub const SYSTEMD_DECLARATION_PRIVILEGE_ADMISSION: LifecyclePrivilegeScopeAdmission =
    LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent;

/// Full static lock-scope capability covering both `MachineSingleInstance` and `UserPrincipalSingleInstance` (`IC-03@v2`).
pub const SYSTEMD_DECLARATION_LOCK_ADMISSION: LifecycleLockScopeAdmission =
    LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance;

/// Principal identifier width admission covering both `EvmBytes20` and `ProtocolBytes64` (`SI-06@v2`, `IC-03@v2`).
pub const SYSTEMD_DECLARATION_PRINCIPAL_ADMISSION: LifecyclePrincipalWidthAdmission =
    LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64;

/// Finality profile admitting both `Compensable` and `Resumable` stages with pre-effect-only post-admission refusals and state-deduplicated crash retries (`SI-06@v2`, `IC-03@v2`).
pub const SYSTEMD_DECLARATION_FINALITY_PROFILE: LifecycleMemberFinalityProfile =
    LifecycleMemberFinalityProfile::CompensableAndResumable {
        primary_finality: LifecycleFinalitySpec::Compensable {
            refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
        },
    };

/// Primary mutating operations that may repeat after an unacknowledged crash (`RestartService`, `IC-03@v2`).
pub const SYSTEMD_CRASH_REPEATING_PRIMARY_MUTATIONS: [LifecyclePrimaryMutationOperation; 1] =
    [LifecyclePrimaryMutationOperation::RestartService];

/// Inner family selection flag (`false`; collaborators are injected directly by the composition root).
pub const SYSTEMD_INNER_FAMILY_SELECTIONS: bool = false;

/// Sealed static or settings-narrowed Linux `systemd` lifecycle member declaration (`SI-06@v2`, `IC-03@v2`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemdLifecycleDeclaration {
    pub(super) privilege_admission: LifecyclePrivilegeScopeAdmission,
    pub(super) lock_admission: LifecycleLockScopeAdmission,
    pub(super) member_declaration: LifecycleMemberDeclaration,
}

/// Fieldless collaborator slot for [`super::declare_systemd_lifecycle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareSystemdLifecycleDeps {}

/// Fieldless parameter slot for [`super::declare_systemd_lifecycle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareSystemdLifecycleParams {}

/// Trusted payload slot for [`super::declare_systemd_lifecycle`], carrying optional validated settings to narrow scopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareSystemdLifecyclePayload<'a> {
    /// Optional validated [`SystemdLifecycleSettings`] narrowing privilege and lock scope admissions.
    pub settings: Option<&'a SystemdLifecycleSettings>,
}

/// Direct infallible return type for [`super::declare_systemd_lifecycle`].
pub type SystemdLifecycleDeclarationReturn = SystemdLifecycleDeclaration;

/// Function pointer alias matching [`super::declare_systemd_lifecycle`].
pub type DeclareSystemdLifecycleFn = for<'a> fn(
    &DeclareSystemdLifecycleDeps,
    DeclareSystemdLifecycleParams,
    DeclareSystemdLifecyclePayload<'a>,
) -> SystemdLifecycleDeclarationReturn;
