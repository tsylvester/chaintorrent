//! Test-support owned-object builders and `Option`-override structs for [`super`].

use lifecycle_port::declaration::LifecycleMemberDeclaration;

use crate::settings::{
    WindowsServiceLifecycleSettingsOverrides, build_windows_service_lifecycle_settings,
};

use super::interface::{
    WindowsServiceLifecycleDeclarationDeps, WindowsServiceLifecycleDeclarationParams,
};
use super::windows_service_lifecycle_declaration;

/// Test-support override struct for [`WindowsServiceLifecycleDeclarationDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsServiceLifecycleDeclarationDepsOverrides {}

/// Builds a [`WindowsServiceLifecycleDeclarationDeps`] value from overrides.
#[must_use]
pub const fn build_windows_service_lifecycle_declaration_deps(
    _overrides: WindowsServiceLifecycleDeclarationDepsOverrides,
) -> WindowsServiceLifecycleDeclarationDeps {
    WindowsServiceLifecycleDeclarationDeps {}
}

/// Test-support override struct for [`WindowsServiceLifecycleDeclarationParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsServiceLifecycleDeclarationParamsOverrides {}

/// Builds a [`WindowsServiceLifecycleDeclarationParams`] value from overrides.
#[must_use]
pub const fn build_windows_service_lifecycle_declaration_params(
    _overrides: WindowsServiceLifecycleDeclarationParamsOverrides,
) -> WindowsServiceLifecycleDeclarationParams {
    WindowsServiceLifecycleDeclarationParams {}
}

/// Builds a real [`LifecycleMemberDeclaration`] via [`windows_service_lifecycle_declaration`] over a built [`crate::settings::WindowsServiceLifecycleSettings`].
#[must_use]
pub fn build_windows_service_lifecycle_declaration(
    overrides: WindowsServiceLifecycleSettingsOverrides,
) -> LifecycleMemberDeclaration {
    let deps = build_windows_service_lifecycle_declaration_deps(
        WindowsServiceLifecycleDeclarationDepsOverrides::default(),
    );
    let params = build_windows_service_lifecycle_declaration_params(
        WindowsServiceLifecycleDeclarationParamsOverrides::default(),
    );
    let settings = build_windows_service_lifecycle_settings(overrides);
    windows_service_lifecycle_declaration(&deps, params, &settings)
}
