//! Public Windows Task Scheduler declaration constants and four-slot standalone declaration types for [`super`].

use lifecycle_port::declaration::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalitySpec,
    LifecycleLockScopeAdmission, LifecycleMemberDeclaration, LifecycleMemberFinalityProfile,
    LifecyclePrimaryMutationOperation, LifecyclePrincipalWidthAdmission,
    LifecyclePrivilegeScopeAdmission,
};

use crate::settings::ScheduledTaskLifecycleSettings;

/// Fixed privilege-scope admission confining Windows Task Scheduler persistence to elevation-free user sessions (`SI-06@v2`).
pub const SCHEDULED_TASK_PRIVILEGE_ADMISSION: LifecyclePrivilegeScopeAdmission =
    LifecyclePrivilegeScopeAdmission::UserPersistentOnly;

/// Fixed single-instance lock admission confining lock custody to the owning user principal (`IC-03@v2`).
pub const SCHEDULED_TASK_LOCK_ADMISSION: LifecycleLockScopeAdmission =
    LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly;

/// Fixed principal-width admission accepting both `EvmBytes20` and `ProtocolBytes64` principals (`SI-06@v2`, `IC-03@v2`).
pub const SCHEDULED_TASK_PRINCIPAL_ADMISSION: LifecyclePrincipalWidthAdmission =
    LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64;

/// Fixed finality profile admitting both `Compensable` and `Resumable` stages with pre-effect-only post-admission refusals (`SI-06@v2`, `IC-03@v2`).
pub const SCHEDULED_TASK_FINALITY_PROFILE: LifecycleMemberFinalityProfile =
    LifecycleMemberFinalityProfile::CompensableAndResumable {
        primary_finality: LifecycleFinalitySpec::Compensable {
            refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
        },
    };

/// Primary mutating operations that may repeat after an unacknowledged crash, in strictly ascending `Ord` order (`IC-03@v2`).
pub const SCHEDULED_TASK_CRASH_REPEATING_MUTATIONS: [LifecyclePrimaryMutationOperation; 3] = [
    LifecyclePrimaryMutationOperation::StartService,
    LifecyclePrimaryMutationOperation::StopService,
    LifecyclePrimaryMutationOperation::RestartService,
];

/// Inner family selection flag (`false`; holder-scoped `filesystem-port` and `idempotency-store-port` handles are injected directly by the composition root).
pub const SCHEDULED_TASK_HAS_INNER_FAMILY_SELECTIONS: bool = false;

/// Fieldless dependency bag for [`super::declare_scheduled_task_lifecycle`] (zero port collaborators, zero `Default`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledTaskDeclarationDeps {}

/// Fieldless parameter bag for [`super::declare_scheduled_task_lifecycle`] (all policies are compile-time constants, zero `Default`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledTaskDeclarationParams {}

/// Trusted payload bag for [`super::declare_scheduled_task_lifecycle`], carrying pre-fold admitted [`ScheduledTaskLifecycleSettings`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTaskDeclarationPayload {
    /// Pre-fold validated Windows Task Scheduler adapter settings from [`crate::settings`].
    pub settings: ScheduledTaskLifecycleSettings,
}

/// Direct infallible return type for [`super::declare_scheduled_task_lifecycle`].
pub type ScheduledTaskDeclarationReturn = LifecycleMemberDeclaration;

/// Function-pointer type alias matching [`super::declare_scheduled_task_lifecycle`].
pub type ScheduledTaskDeclarationFn = fn(
    &ScheduledTaskDeclarationDeps,
    ScheduledTaskDeclarationParams,
    ScheduledTaskDeclarationPayload,
) -> ScheduledTaskDeclarationReturn;
