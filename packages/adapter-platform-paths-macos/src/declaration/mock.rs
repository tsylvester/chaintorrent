//! Reusable `test-support` builders (`*Overrides` and `build_*`) for [`super`].

use platform_paths_port::declaration::PlatformPathsMemberDeclaration;

use crate::settings::{
    MacosPlatformPathsSettings, MacosPlatformPathsSettingsConstructorParamsOverrides,
    build_macos_platform_paths_settings,
};

use super::declare_macos_platform_paths_member;
use super::interface::{
    DeclareMacosPlatformPathsMemberDeps, DeclareMacosPlatformPathsMemberParams,
    DeclareMacosPlatformPathsMemberPayload,
};

/// Optional field overrides for [`build_declare_macos_platform_paths_member_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMacosPlatformPathsMemberDepsOverrides {}

/// Builds fieldless collaborator dependencies for [`declare_macos_platform_paths_member`].
#[must_use]
pub const fn build_declare_macos_platform_paths_member_deps(
    _overrides: DeclareMacosPlatformPathsMemberDepsOverrides,
) -> DeclareMacosPlatformPathsMemberDeps {
    DeclareMacosPlatformPathsMemberDeps {}
}

/// Optional field overrides for [`build_declare_macos_platform_paths_member_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMacosPlatformPathsMemberParamsOverrides {}

/// Builds fieldless parameters for [`declare_macos_platform_paths_member`].
#[must_use]
pub const fn build_declare_macos_platform_paths_member_params(
    _overrides: DeclareMacosPlatformPathsMemberParamsOverrides,
) -> DeclareMacosPlatformPathsMemberParams {
    DeclareMacosPlatformPathsMemberParams {}
}

/// Optional field overrides for [`build_declare_macos_platform_paths_member_payload`] and [`build_macos_platform_paths_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMacosPlatformPathsMemberPayloadOverrides {
    /// Optional replacement admitted [`MacosPlatformPathsSettings`].
    pub settings: Option<MacosPlatformPathsSettings>,
}

/// Builds a valid [`DeclareMacosPlatformPathsMemberPayload`] defaulting to [`build_macos_platform_paths_settings`].
#[must_use]
pub fn build_declare_macos_platform_paths_member_payload(
    overrides: DeclareMacosPlatformPathsMemberPayloadOverrides,
) -> DeclareMacosPlatformPathsMemberPayload {
    DeclareMacosPlatformPathsMemberPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_macos_platform_paths_settings(
                MacosPlatformPathsSettingsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a real [`PlatformPathsMemberDeclaration`] for macOS through [`declare_macos_platform_paths_member`].
#[must_use]
pub fn build_macos_platform_paths_member_declaration(
    overrides: DeclareMacosPlatformPathsMemberPayloadOverrides,
) -> PlatformPathsMemberDeclaration {
    let deps = build_declare_macos_platform_paths_member_deps(
        DeclareMacosPlatformPathsMemberDepsOverrides::default(),
    );
    let params = build_declare_macos_platform_paths_member_params(
        DeclareMacosPlatformPathsMemberParamsOverrides::default(),
    );
    let payload = build_declare_macos_platform_paths_member_payload(overrides);
    declare_macos_platform_paths_member(&deps, params, payload)
}
