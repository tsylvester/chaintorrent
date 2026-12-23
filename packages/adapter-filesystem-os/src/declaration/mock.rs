//! Reusable `test-support` owned-object builders and production-typed function mock for [`super`].

use crate::settings::{
    OsFilesystemSettings, OsFilesystemSettingsOverrides, build_os_filesystem_settings,
};

use super::declare_os_filesystem;
use super::interface::{
    DeclareOsFilesystemDeps, DeclareOsFilesystemParams, DeclareOsFilesystemPayload,
    DeclareOsFilesystemReturn,
};

/// Optional field overrides for [`build_declare_os_filesystem_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareOsFilesystemDepsOverrides {}

/// Builds a valid fieldless [`DeclareOsFilesystemDeps`] instance.
#[must_use]
pub const fn build_declare_os_filesystem_deps(
    overrides: DeclareOsFilesystemDepsOverrides,
) -> DeclareOsFilesystemDeps {
    let DeclareOsFilesystemDepsOverrides {} = overrides;
    DeclareOsFilesystemDeps {}
}

/// Optional field overrides for [`build_declare_os_filesystem_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareOsFilesystemParamsOverrides {}

/// Builds a valid fieldless [`DeclareOsFilesystemParams`] instance.
#[must_use]
pub const fn build_declare_os_filesystem_params(
    overrides: DeclareOsFilesystemParamsOverrides,
) -> DeclareOsFilesystemParams {
    let DeclareOsFilesystemParamsOverrides {} = overrides;
    DeclareOsFilesystemParams {}
}

/// Optional field overrides for [`build_declare_os_filesystem_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareOsFilesystemPayloadOverrides {
    /// Optional replacement admitted [`OsFilesystemSettings`] (defaults to [`build_os_filesystem_settings`]).
    pub settings: Option<OsFilesystemSettings>,
}

/// Builds a valid [`DeclareOsFilesystemPayload`] defaulting `settings` through [`build_os_filesystem_settings`].
#[must_use]
pub fn build_declare_os_filesystem_payload(
    overrides: DeclareOsFilesystemPayloadOverrides,
) -> DeclareOsFilesystemPayload {
    DeclareOsFilesystemPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_os_filesystem_settings(OsFilesystemSettingsOverrides::default())
        }),
    }
}

/// Production-typed function mock implementing [`super::DeclareOsFilesystemFn`] and returning built defaults via [`declare_os_filesystem`].
pub fn mock_declare_os_filesystem(
    _deps: &DeclareOsFilesystemDeps,
    _params: DeclareOsFilesystemParams,
    _payload: DeclareOsFilesystemPayload,
) -> DeclareOsFilesystemReturn {
    let default_deps =
        build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let default_params =
        build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let default_payload =
        build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides::default());
    declare_os_filesystem(&default_deps, default_params, default_payload)
}
