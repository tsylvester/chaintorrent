//! Reusable `test-support` owned-object overrides and builders for [`super`] (zero closed-enum builders, zero `Default` bounds on generics, zero `port_substitute`).

use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, OnboardingEntrySurface,
};
use install_stage_port::error::InstallStageDisposition;
use platform_paths_port::error::build_platform_paths_error;

use super::interface::{
    InstallCoordinatorError, InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams,
    InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};

/// Optional field overrides for [`build_install_coordinator_refusal_error_params`] and [`build_install_coordinator_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallCoordinatorRefusalErrorParamsOverrides {
    /// Optional replacement coordinator-local refusal payload (defaults to `InstallTimeScriptForbidden` on `NpmBootstrap`).
    pub refusal: Option<InstallCoordinatorRefusal>,
    /// Optional explicit disposition override (`Some(None)` clears it; defaults to `None`).
    pub disposition_override: Option<Option<InstallStageDisposition>>,
    /// Optional lifecycle operation context (`Some(None)` clears it; defaults to `Some(CleanInstall)`).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional durable checkpoint context (`Some(None)` clears it; defaults to `Some(PlatformDetected)`).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
}

/// Builds valid [`InstallCoordinatorRefusalErrorParams`] defaulting to `InstallTimeScriptForbidden` on `NpmBootstrap`, `CleanInstall`, and `PlatformDetected`.
#[must_use]
pub fn build_install_coordinator_refusal_error_params(
    overrides: InstallCoordinatorRefusalErrorParamsOverrides,
) -> InstallCoordinatorRefusalErrorParams {
    InstallCoordinatorRefusalErrorParams {
        refusal: overrides.refusal.unwrap_or(
            InstallCoordinatorRefusal::InstallTimeScriptForbidden {
                entry_surface: OnboardingEntrySurface::NpmBootstrap,
            },
        ),
        disposition_override: overrides.disposition_override.unwrap_or(None),
        operation: overrides
            .operation
            .unwrap_or(Some(InstallOperationKind::CleanInstall)),
        checkpoint: overrides
            .checkpoint
            .unwrap_or(Some(InstallCheckpointKind::PlatformDetected)),
    }
}

/// Optional field overrides for [`build_install_coordinator_inner_error_params`] and [`build_inner_install_coordinator_error`].
#[derive(Debug, Default)]
pub struct InstallCoordinatorInnerErrorParamsOverrides {
    /// Optional replacement confined inner-family error (defaults to a valid `PlatformPathsError`).
    pub inner: Option<InstallCoordinatorInnerError>,
    /// Optional explicit disposition override (`Some(None)` clears it; defaults to `None`).
    pub disposition_override: Option<Option<InstallStageDisposition>>,
    /// Optional lifecycle operation context (`Some(None)` clears it; defaults to `Some(CleanInstall)`).
    pub operation: Option<Option<InstallOperationKind>>,
    /// Optional durable checkpoint context (`Some(None)` clears it; defaults to `Some(PlatformDetected)`).
    pub checkpoint: Option<Option<InstallCheckpointKind>>,
}

/// Builds valid [`InstallCoordinatorInnerErrorParams`] defaulting to a confined `PlatformPathsError`, `CleanInstall`, and `PlatformDetected`.
#[must_use]
pub fn build_install_coordinator_inner_error_params(
    overrides: InstallCoordinatorInnerErrorParamsOverrides,
) -> InstallCoordinatorInnerErrorParams {
    InstallCoordinatorInnerErrorParams {
        inner: overrides.inner.unwrap_or_else(|| {
            InstallCoordinatorInnerError::from(build_platform_paths_error(Default::default()))
        }),
        disposition_override: overrides.disposition_override.unwrap_or(None),
        operation: overrides
            .operation
            .unwrap_or(Some(InstallOperationKind::CleanInstall)),
        checkpoint: overrides
            .checkpoint
            .unwrap_or(Some(InstallCheckpointKind::PlatformDetected)),
    }
}

/// Builds a valid coordinator-local refusal [`InstallCoordinatorError`] through [`InstallCoordinatorError::from_refusal`].
#[must_use]
pub fn build_install_coordinator_error(
    overrides: InstallCoordinatorRefusalErrorParamsOverrides,
) -> InstallCoordinatorError {
    InstallCoordinatorError::from_refusal(build_install_coordinator_refusal_error_params(overrides))
}

/// Builds a valid inner-family [`InstallCoordinatorError`] through [`InstallCoordinatorError::from_inner_error`].
#[must_use]
pub fn build_inner_install_coordinator_error(
    overrides: InstallCoordinatorInnerErrorParamsOverrides,
) -> InstallCoordinatorError {
    InstallCoordinatorError::from_inner_error(build_install_coordinator_inner_error_params(
        overrides,
    ))
}
