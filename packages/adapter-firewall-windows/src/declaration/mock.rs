//! Test-support `Option`-override builders, validated member declaration builder, and standalone function mock for [`super`].

use firewall_port::declaration::{
    FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParamsOverrides,
    build_firewall_member_declaration,
};

use crate::settings::{
    WindowsFirewallSettings, WindowsFirewallSettingsOverrides, build_windows_firewall_settings,
};

use super::interface::{
    WINDOWS_FIREWALL_IDENTIFIER, WindowsFirewallDeclarationDeps, WindowsFirewallDeclarationParams,
    WindowsFirewallDeclarationPayload, WindowsFirewallDeclarationReturn,
};
use super::windows_firewall_declaration;

/// Test-support override struct for [`WindowsFirewallDeclarationDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallDeclarationDepsOverrides {}

/// Builds a [`WindowsFirewallDeclarationDeps`] value from overrides.
#[must_use]
pub const fn build_windows_firewall_declaration_deps(
    _overrides: WindowsFirewallDeclarationDepsOverrides,
) -> WindowsFirewallDeclarationDeps {
    WindowsFirewallDeclarationDeps {}
}

/// Test-support override struct for [`WindowsFirewallDeclarationParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallDeclarationParamsOverrides {}

/// Builds a [`WindowsFirewallDeclarationParams`] value from overrides.
#[must_use]
pub const fn build_windows_firewall_declaration_params(
    _overrides: WindowsFirewallDeclarationParamsOverrides,
) -> WindowsFirewallDeclarationParams {
    WindowsFirewallDeclarationParams {}
}

/// Test-support override struct for [`WindowsFirewallDeclarationPayload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallDeclarationPayloadOverrides {
    /// Optional override for `settings`.
    pub settings: Option<WindowsFirewallSettings>,
}

/// Builds a [`WindowsFirewallDeclarationPayload`] value from fail-closed defaults and overrides.
#[must_use]
pub fn build_windows_firewall_declaration_payload(
    overrides: WindowsFirewallDeclarationPayloadOverrides,
) -> WindowsFirewallDeclarationPayload {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_windows_firewall_settings(WindowsFirewallSettingsOverrides::default())
    });
    WindowsFirewallDeclarationPayload { settings }
}

/// Builds a validated [`FirewallMemberDeclaration`] for [`WINDOWS_FIREWALL_IDENTIFIER`] from [`build_windows_firewall_settings`].
#[must_use]
pub fn build_windows_firewall_declaration(
    overrides: WindowsFirewallSettingsOverrides,
) -> FirewallMemberDeclaration {
    let deps =
        build_windows_firewall_declaration_deps(WindowsFirewallDeclarationDepsOverrides::default());
    let params = build_windows_firewall_declaration_params(
        WindowsFirewallDeclarationParamsOverrides::default(),
    );
    let payload =
        build_windows_firewall_declaration_payload(WindowsFirewallDeclarationPayloadOverrides {
            settings: Some(build_windows_firewall_settings(overrides)),
        });
    match windows_firewall_declaration(&deps, params, payload) {
        Ok(declaration) => declaration,
        Err(_) => {
            build_firewall_member_declaration(FirewallMemberDeclarationConstructorParamsOverrides {
                identifier: Some(WINDOWS_FIREWALL_IDENTIFIER),
                ..Default::default()
            })
        }
    }
}

/// Standalone function mock forwarding directly to [`windows_firewall_declaration`].
pub fn mock_windows_firewall_declaration(
    deps: &WindowsFirewallDeclarationDeps,
    params: WindowsFirewallDeclarationParams,
    payload: WindowsFirewallDeclarationPayload,
) -> WindowsFirewallDeclarationReturn {
    windows_firewall_declaration(deps, params, payload)
}
