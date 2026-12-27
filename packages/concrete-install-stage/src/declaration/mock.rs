//! Reusable `test-support` owned-object overrides and builders for [`super`].

use install_stage_port::declaration::{
    HealthReportFormDescriptor, IdentityOnboardingMode, InstallCompositionFormDescriptor,
    InstallCompositionFormDescriptorOverrides, InstallConsentFormDescriptor, InstallControlSurface,
    InstallOperatingMode, InstallOperationKind, InstallStageFinalityMode, OnboardingEntrySurface,
    OnboardingSecretFormDescriptor, PlatformTargetFormDescriptor, RedirectFormDescriptor,
    RepairFormDescriptor, StoreRootLayoutFormDescriptor, SwarmClientProvisioningMode,
    UninstallPreservationPolicy, UpdateFormDescriptor, build_health_report_form_descriptor,
    build_install_composition_form_descriptor, build_install_consent_form_descriptor,
    build_platform_target_form_descriptor, build_store_root_layout_form_descriptor,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

use super::interface::{CoordinatorAdmissionContext, CoordinatorPlanRequest};

/// Optional field overrides for [`build_coordinator_plan_request`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CoordinatorPlanRequestOverrides {
    /// Optional replacement onboarding entry surface (defaults to [`OnboardingEntrySurface::NpmBootstrap`]).
    pub entry_surface: Option<OnboardingEntrySurface>,
    /// Optional replacement control surface (defaults to [`InstallControlSurface::Cli`]).
    pub control_surface: Option<InstallControlSurface>,
    /// Optional replacement lifecycle operation kind (defaults to [`InstallOperationKind::CleanInstall`]).
    pub operation: Option<InstallOperationKind>,
    /// Optional explicit finality override passed through to [`CoordinatorPlanRequest::finality_override`].
    pub finality_override: Option<InstallStageFinalityMode>,
    /// Optional explicit operating-mode override passed through to [`CoordinatorPlanRequest::operating_mode_override`].
    pub operating_mode_override: Option<InstallOperatingMode>,
    /// Optional explicit swarm-provisioning override passed through to [`CoordinatorPlanRequest::swarm_provisioning_override`].
    pub swarm_provisioning_override: Option<SwarmClientProvisioningMode>,
    /// Optional explicit identity-onboarding override passed through to [`CoordinatorPlanRequest::identity_onboarding_override`].
    pub identity_onboarding_override: Option<IdentityOnboardingMode>,
}

/// Builds a valid [`CoordinatorPlanRequest`] defaulting to `NpmBootstrap`, `Cli`, `CleanInstall`, and no explicit overrides.
#[must_use]
pub fn build_coordinator_plan_request(
    overrides: CoordinatorPlanRequestOverrides,
) -> CoordinatorPlanRequest {
    CoordinatorPlanRequest {
        entry_surface: overrides
            .entry_surface
            .unwrap_or(OnboardingEntrySurface::NpmBootstrap),
        control_surface: overrides
            .control_surface
            .unwrap_or(InstallControlSurface::Cli),
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        finality_override: overrides.finality_override,
        operating_mode_override: overrides.operating_mode_override,
        swarm_provisioning_override: overrides.swarm_provisioning_override,
        identity_onboarding_override: overrides.identity_onboarding_override,
    }
}

/// Optional field overrides for [`build_coordinator_admission_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoordinatorAdmissionContextOverrides {
    /// Optional replacement platform target form descriptor.
    pub platform: Option<PlatformTargetFormDescriptor>,
    /// Optional replacement six-store-root and IPC permission layout form descriptor.
    pub store_root_layout: Option<StoreRootLayoutFormDescriptor>,
    /// Optional replacement onboarding consent form descriptor.
    pub consent: Option<InstallConsentFormDescriptor>,
    /// Optional replacement reversible redirect form descriptor.
    pub redirect: Option<RedirectFormDescriptor>,
    /// Optional replacement cross-family composition plan descriptor.
    pub composition: Option<InstallCompositionFormDescriptor>,
    /// Optional custody-protected onboarding secret form descriptor (defaults to `None`).
    pub onboarding_secret: Option<OnboardingSecretFormDescriptor>,
    /// Optional signed atomic update form descriptor (defaults to `None`).
    pub update: Option<UpdateFormDescriptor>,
    /// Optional state-preserving repair form descriptor (defaults to `None`).
    pub repair: Option<RepairFormDescriptor>,
    /// Optional uninstall preservation policy (defaults to `None`).
    pub uninstall_policy: Option<UninstallPreservationPolicy>,
    /// Optional replacement active end-to-end health report form descriptor.
    pub health_report: Option<HealthReportFormDescriptor>,
}

/// Builds a valid [`CoordinatorAdmissionContext`] aligned with [`crate::settings::Settings::defaults`] and [`build_coordinator_plan_request`].
#[must_use]
pub fn build_coordinator_admission_context(
    overrides: CoordinatorAdmissionContextOverrides,
) -> CoordinatorAdmissionContext {
    CoordinatorAdmissionContext {
        platform: overrides
            .platform
            .unwrap_or_else(|| build_platform_target_form_descriptor(Default::default())),
        store_root_layout: overrides
            .store_root_layout
            .unwrap_or_else(|| build_store_root_layout_form_descriptor(Default::default())),
        consent: overrides
            .consent
            .unwrap_or_else(|| build_install_consent_form_descriptor(Default::default())),
        redirect: overrides
            .redirect
            .unwrap_or(RedirectFormDescriptor::DeclinedNoMutation),
        composition: overrides.composition.unwrap_or_else(|| {
            build_install_composition_form_descriptor(InstallCompositionFormDescriptorOverrides {
                release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                ..Default::default()
            })
        }),
        onboarding_secret: overrides.onboarding_secret,
        update: overrides.update,
        repair: overrides.repair,
        uninstall_policy: overrides.uninstall_policy,
        health_report: overrides
            .health_report
            .unwrap_or_else(|| build_health_report_form_descriptor(Default::default())),
    }
}
