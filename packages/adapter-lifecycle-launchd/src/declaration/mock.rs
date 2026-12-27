//! Test-support `Overrides` structs and `build_*` builders for [`super`].

use crate::settings::{
    LaunchdLifecycleSettings, LaunchdLifecycleSettingsOverrides, build_launchd_lifecycle_settings,
};

use super::interface::{
    DeclareLaunchdLifecycleDeps, DeclareLaunchdLifecycleParams, DeclareLaunchdLifecyclePayload,
    LaunchdLifecycleDeclaration,
};

/// Fieldless overrides struct for [`build_declare_launchd_lifecycle_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareLaunchdLifecycleDepsOverrides {}

/// Builds [`DeclareLaunchdLifecycleDeps`] for tests and downstream harnesses.
#[must_use]
pub fn build_declare_launchd_lifecycle_deps(
    _overrides: DeclareLaunchdLifecycleDepsOverrides,
) -> DeclareLaunchdLifecycleDeps {
    DeclareLaunchdLifecycleDeps {}
}

/// Fieldless overrides struct for [`build_declare_launchd_lifecycle_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareLaunchdLifecycleParamsOverrides {}

/// Builds [`DeclareLaunchdLifecycleParams`] for tests and downstream harnesses.
#[must_use]
pub fn build_declare_launchd_lifecycle_params(
    _overrides: DeclareLaunchdLifecycleParamsOverrides,
) -> DeclareLaunchdLifecycleParams {
    DeclareLaunchdLifecycleParams {}
}

/// Fieldless overrides struct for [`build_declare_launchd_lifecycle_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareLaunchdLifecyclePayloadOverrides {}

/// Builds [`DeclareLaunchdLifecyclePayload`] over a caller-owned [`LaunchdLifecycleSettings`].
#[must_use]
pub fn build_declare_launchd_lifecycle_payload<'a>(
    settings: &'a LaunchdLifecycleSettings,
    _overrides: DeclareLaunchdLifecyclePayloadOverrides,
) -> DeclareLaunchdLifecyclePayload<'a> {
    DeclareLaunchdLifecyclePayload { settings }
}

/// Overrides for [`build_launchd_lifecycle_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchdLifecycleDeclarationOverrides {
    /// Optional validated [`LaunchdLifecycleSettings`] override.
    pub settings: Option<LaunchdLifecycleSettings>,
}

/// Builds a validated [`LaunchdLifecycleDeclaration`] defaulting via [`build_launchd_lifecycle_settings`].
#[must_use]
pub fn build_launchd_lifecycle_declaration(
    overrides: LaunchdLifecycleDeclarationOverrides,
) -> LaunchdLifecycleDeclaration {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_launchd_lifecycle_settings(LaunchdLifecycleSettingsOverrides::default())
    });
    LaunchdLifecycleDeclaration::from_validated(&settings)
}
