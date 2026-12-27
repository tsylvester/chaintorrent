//! Public constants and four-slot standalone declaration signature types for [`super`].

use lifecycle_port::declaration::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalitySpec,
    LifecycleMemberDeclaration, LifecycleMemberFinalityProfile, LifecyclePrimaryMutationOperation,
    LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScopeAdmission,
};

use crate::settings::WindowsServiceLifecycleSettings;

/// Fixed privilege-scope admission restricting Windows SCM services exclusively to [`lifecycle_port::declaration::LifecyclePrivilegeScope::SystemElevated`] (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_ADMISSION: LifecyclePrivilegeScopeAdmission =
    LifecyclePrivilegeScopeAdmission::SystemElevatedOnly;

/// Fixed principal-width admission covering both `EvmBytes20` (`Base`) and `ProtocolBytes64` (`Chain_PQ`) principals (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_LIFECYCLE_PRINCIPAL_ADMISSION: LifecyclePrincipalWidthAdmission =
    LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64;

/// Fixed finality profile declaring both `Compensable` and `Resumable` finality modes with `Compensable` primary finality allowing post-effect refusals after admission and state-deduplicated default crash repetition (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_LIFECYCLE_FINALITY_PROFILE: LifecycleMemberFinalityProfile =
    LifecycleMemberFinalityProfile::CompensableAndResumable {
        primary_finality: LifecycleFinalitySpec::Compensable {
            refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
        },
    };

/// Strictly ascending `Ord` set of primary mutating Windows SCM operations classified as [`LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash`] (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS: [LifecyclePrimaryMutationOperation;
    3] = [
    LifecyclePrimaryMutationOperation::StartService,
    LifecyclePrimaryMutationOperation::StopService,
    LifecyclePrimaryMutationOperation::RestartService,
];

/// Fixed inner-family-selection flag (`false`; collaborators are injected directly by the composition root, `SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_HAS_INNER_FAMILY_SELECTIONS: bool = false;

/// Fieldless collaborator slot for [`super::windows_service_lifecycle_declaration`] (zero production `Default` impl).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsServiceLifecycleDeclarationDeps {}

/// Fieldless parameter slot for [`super::windows_service_lifecycle_declaration`] (zero production `Default` impl).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsServiceLifecycleDeclarationParams {}

/// Infallible return type for [`super::windows_service_lifecycle_declaration`].
pub type WindowsServiceLifecycleDeclarationReturn = LifecycleMemberDeclaration;

/// Function pointer alias matching [`super::windows_service_lifecycle_declaration`].
pub type WindowsServiceLifecycleDeclarationFn = fn(
    &WindowsServiceLifecycleDeclarationDeps,
    WindowsServiceLifecycleDeclarationParams,
    &WindowsServiceLifecycleSettings,
) -> WindowsServiceLifecycleDeclarationReturn;
