//! Test-support builders, `Option`-override structs, and standalone function mock for [`super`].

use crate::settings::SystemdLifecycleSettings;

use super::declare_systemd_lifecycle;
use super::interface::{
    DeclareSystemdLifecycleDeps, DeclareSystemdLifecycleParams, DeclareSystemdLifecyclePayload,
    SystemdLifecycleDeclaration, SystemdLifecycleDeclarationReturn,
};

/// Test-support override struct for [`DeclareSystemdLifecycleDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareSystemdLifecycleDepsOverrides {}

/// Builds a [`DeclareSystemdLifecycleDeps`] value from overrides.
#[must_use]
pub const fn build_declare_systemd_lifecycle_deps(
    _overrides: DeclareSystemdLifecycleDepsOverrides,
) -> DeclareSystemdLifecycleDeps {
    DeclareSystemdLifecycleDeps {}
}

/// Test-support override struct for [`DeclareSystemdLifecycleParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareSystemdLifecycleParamsOverrides {}

/// Builds a [`DeclareSystemdLifecycleParams`] value from overrides.
#[must_use]
pub const fn build_declare_systemd_lifecycle_params(
    _overrides: DeclareSystemdLifecycleParamsOverrides,
) -> DeclareSystemdLifecycleParams {
    DeclareSystemdLifecycleParams {}
}

/// Test-support override struct for [`DeclareSystemdLifecyclePayload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareSystemdLifecyclePayloadOverrides<'a> {
    /// Optional override for `settings` (`Some(None)` explicitly clears; defaults to `None`).
    pub settings: Option<Option<&'a SystemdLifecycleSettings>>,
}

/// Builds a [`DeclareSystemdLifecyclePayload`] value defaulting `settings` to `None`.
#[must_use]
pub const fn build_declare_systemd_lifecycle_payload<'a>(
    overrides: DeclareSystemdLifecyclePayloadOverrides<'a>,
) -> DeclareSystemdLifecyclePayload<'a> {
    let settings = match overrides.settings {
        Some(explicit) => explicit,
        None => None,
    };
    DeclareSystemdLifecyclePayload { settings }
}

/// Builds a [`SystemdLifecycleDeclaration`] by delegating to [`declare_systemd_lifecycle`].
#[must_use]
pub fn build_systemd_lifecycle_declaration(
    settings: Option<&SystemdLifecycleSettings>,
) -> SystemdLifecycleDeclaration {
    let deps = build_declare_systemd_lifecycle_deps(DeclareSystemdLifecycleDepsOverrides {});
    let params = build_declare_systemd_lifecycle_params(DeclareSystemdLifecycleParamsOverrides {});
    let payload =
        build_declare_systemd_lifecycle_payload(DeclareSystemdLifecyclePayloadOverrides {
            settings: Some(settings),
        });
    declare_systemd_lifecycle(&deps, params, payload)
}

/// Standalone function mock matching [`super::DeclareSystemdLifecycleFn`].
#[must_use]
pub fn mock_declare_systemd_lifecycle(
    _deps: &DeclareSystemdLifecycleDeps,
    _params: DeclareSystemdLifecycleParams,
    _payload: DeclareSystemdLifecyclePayload<'_>,
) -> SystemdLifecycleDeclarationReturn {
    SystemdLifecycleDeclaration::static_declaration()
}
