//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`super`].

use artifact_verifier_port::declaration::ArtifactVerifierOutput;
use cas_port::call::{CasCallParams, build_cas_call_params};
use install_stage_port::declaration::{
    InstallControlSurface, InstallOperatingMode, InstallOperationKind,
    PlatformTargetFormDescriptor, RedirectScopeKind, ServiceFacilityKind, ServiceLifecycleAction,
    build_platform_target_form_descriptor,
};
use platform_paths_port::call::{PlatformPathsCallParams, build_platform_paths_call_params};
use protocol_products::merkle_commitment::MerkleRoot;
use storage_port::call::{StorageCallParams, build_storage_call_params};

use crate::settings::Settings;

use super::interface::{
    ActiveHealthProbeParams, PlatformArtifactVerificationOutcome,
    PlatformArtifactVerificationParams, RedirectProvisioningParams, ServiceAndFirewallOutcome,
    ServiceAndFirewallParams, StoreRootProvisioningParams,
};

/// Optional field overrides for [`build_platform_artifact_verification_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PlatformArtifactVerificationParamsOverrides {
    /// Optional replacement installation lifecycle operation kind (defaults to [`InstallOperationKind::CleanInstall`]).
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement platform target form descriptor (defaults to Linux/x86_64/SystemdUser/Sigstore).
    pub platform: Option<PlatformTargetFormDescriptor>,
}

/// Builds a valid [`PlatformArtifactVerificationParams`] borrowing the handed `settings`.
#[must_use]
pub(crate) fn build_platform_artifact_verification_params(
    settings: &Settings,
    overrides: PlatformArtifactVerificationParamsOverrides,
) -> PlatformArtifactVerificationParams<'_> {
    PlatformArtifactVerificationParams {
        settings,
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        platform: overrides
            .platform
            .unwrap_or_else(|| build_platform_target_form_descriptor(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_artifact_verification_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PlatformArtifactVerificationOutcomeOverrides {
    /// Optional replacement effective service facility (defaults to [`ServiceFacilityKind::SystemdUser`]).
    pub effective_service_facility: Option<ServiceFacilityKind>,
    /// Optional replacement authenticated artifact root (defaults to `None`).
    pub authenticated_artifact_root: Option<MerkleRoot>,
    /// Optional replacement verifier output (defaults to `None`).
    pub verifier_output: Option<ArtifactVerifierOutput>,
}

/// Builds a valid [`PlatformArtifactVerificationOutcome`] defaulting to `SystemdUser` with no artifact output.
#[must_use]
pub(crate) fn build_platform_artifact_verification_outcome(
    overrides: PlatformArtifactVerificationOutcomeOverrides,
) -> PlatformArtifactVerificationOutcome {
    PlatformArtifactVerificationOutcome {
        effective_service_facility: overrides
            .effective_service_facility
            .unwrap_or(ServiceFacilityKind::SystemdUser),
        authenticated_artifact_root: overrides.authenticated_artifact_root,
        verifier_output: overrides.verifier_output,
    }
}

/// Optional field overrides for [`build_store_root_provisioning_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoreRootProvisioningParamsOverrides {
    /// Optional replacement installation lifecycle operation kind (defaults to [`InstallOperationKind::CleanInstall`]).
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement effective service facility (defaults to [`ServiceFacilityKind::SystemdUser`]).
    pub effective_service_facility: Option<ServiceFacilityKind>,
    /// Optional replacement `platform-paths-port` call parameters.
    pub platform_paths_params: Option<PlatformPathsCallParams>,
    /// Optional replacement `storage-port` call parameters.
    pub storage_params: Option<StorageCallParams>,
    /// Optional replacement `cas-port` call parameters.
    pub cas_params: Option<CasCallParams>,
}

/// Builds a valid [`StoreRootProvisioningParams`] aligned with unprivileged user provisioning defaults.
#[must_use]
pub(crate) fn build_store_root_provisioning_params(
    overrides: StoreRootProvisioningParamsOverrides,
) -> StoreRootProvisioningParams {
    StoreRootProvisioningParams {
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        effective_service_facility: overrides
            .effective_service_facility
            .unwrap_or(ServiceFacilityKind::SystemdUser),
        platform_paths_params: overrides
            .platform_paths_params
            .unwrap_or_else(|| build_platform_paths_call_params(Default::default())),
        storage_params: overrides
            .storage_params
            .unwrap_or_else(|| build_storage_call_params(Default::default())),
        cas_params: overrides
            .cas_params
            .unwrap_or_else(|| build_cas_call_params(Default::default())),
    }
}

/// Optional field overrides for [`build_service_and_firewall_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServiceAndFirewallParamsOverrides {
    /// Optional replacement installation lifecycle operation kind (defaults to [`InstallOperationKind::CleanInstall`]).
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement effective service facility (defaults to [`ServiceFacilityKind::SystemdUser`]).
    pub effective_service_facility: Option<ServiceFacilityKind>,
    /// Optional replacement firewall consent acceptance flag (defaults to `false`).
    pub firewall_consent_accepted: Option<bool>,
}

/// Builds a valid [`ServiceAndFirewallParams`] defaulting to `CleanInstall`, `SystemdUser`, and no firewall consent.
#[must_use]
pub(crate) fn build_service_and_firewall_params(
    overrides: ServiceAndFirewallParamsOverrides,
) -> ServiceAndFirewallParams {
    ServiceAndFirewallParams {
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        effective_service_facility: overrides
            .effective_service_facility
            .unwrap_or(ServiceFacilityKind::SystemdUser),
        firewall_consent_accepted: overrides.firewall_consent_accepted.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_service_and_firewall_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServiceAndFirewallOutcomeOverrides {
    /// Optional replacement chronological service actions list (defaults to empty `Vec`).
    pub service_actions_applied: Option<Vec<ServiceLifecycleAction>>,
    /// Optional replacement firewall-applied flag (defaults to `false`).
    pub firewall_rule_applied: Option<bool>,
    /// Optional replacement identity-and-recovery preservation flag (defaults to `true`).
    pub identity_and_recovery_preserved: Option<bool>,
    /// Optional replacement plaintext CAS preservation flag (defaults to `true`).
    pub plaintext_cas_preserved: Option<bool>,
}

/// Builds a valid [`ServiceAndFirewallOutcome`] preserving identity/recovery and plaintext CAS by default.
#[must_use]
pub(crate) fn build_service_and_firewall_outcome(
    overrides: ServiceAndFirewallOutcomeOverrides,
) -> ServiceAndFirewallOutcome {
    ServiceAndFirewallOutcome {
        service_actions_applied: overrides.service_actions_applied.unwrap_or_default(),
        firewall_rule_applied: overrides.firewall_rule_applied.unwrap_or(false),
        identity_and_recovery_preserved: overrides.identity_and_recovery_preserved.unwrap_or(true),
        plaintext_cas_preserved: overrides.plaintext_cas_preserved.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_redirect_provisioning_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RedirectProvisioningParamsOverrides {
    /// Optional replacement installation lifecycle operation kind (defaults to [`InstallOperationKind::CleanInstall`]).
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement fallback redirect scope (defaults to [`RedirectScopeKind::User`]).
    pub fallback_scope: Option<RedirectScopeKind>,
}

/// Builds a valid [`RedirectProvisioningParams`] defaulting to `CleanInstall` and `RedirectScopeKind::User`.
#[must_use]
pub(crate) fn build_redirect_provisioning_params(
    overrides: RedirectProvisioningParamsOverrides,
) -> RedirectProvisioningParams {
    RedirectProvisioningParams {
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        fallback_scope: overrides.fallback_scope.unwrap_or(RedirectScopeKind::User),
    }
}

/// Optional field overrides for [`build_active_health_probe_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ActiveHealthProbeParamsOverrides {
    /// Optional replacement installation lifecycle operation kind (defaults to [`InstallOperationKind::CleanInstall`]).
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement operating mode (defaults to [`InstallOperatingMode::FullNetworked`]).
    pub operating_mode: Option<InstallOperatingMode>,
    /// Optional replacement control surface (defaults to [`InstallControlSurface::Cli`]).
    pub control_surface: Option<InstallControlSurface>,
    /// Optional replacement readiness enforcement flag (defaults to `true`).
    pub require_ready: Option<bool>,
}

/// Builds a valid [`ActiveHealthProbeParams`] borrowing the handed `settings`.
#[must_use]
pub(crate) fn build_active_health_probe_params(
    settings: &Settings,
    overrides: ActiveHealthProbeParamsOverrides,
) -> ActiveHealthProbeParams<'_> {
    ActiveHealthProbeParams {
        settings,
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(InstallOperatingMode::FullNetworked),
        control_surface: overrides
            .control_surface
            .unwrap_or(InstallControlSurface::Cli),
        require_ready: overrides.require_ready.unwrap_or(true),
    }
}
