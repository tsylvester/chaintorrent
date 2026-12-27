//! Reusable `test-support` builders for [`super`].

use firewall_port::declaration::{
    FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParamsOverrides,
    build_firewall_member_declaration,
};

use crate::settings::{
    MacosFirewallSettings, MacosFirewallSettingsOverrides, build_macos_firewall_settings,
};

use super::declare_macos_firewall_member;
use super::interface::{
    DeclareMacosFirewallMemberDeps, DeclareMacosFirewallMemberParams,
    DeclareMacosFirewallMemberPayload, MACOS_FIREWALL_DECLARATION_IDENTIFIER,
};

/// Fieldless overrides struct for [`build_declare_macos_firewall_member_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareMacosFirewallMemberDepsOverrides {}

/// Builds [`DeclareMacosFirewallMemberDeps`] for unit and contract tests.
#[must_use]
pub fn build_declare_macos_firewall_member_deps(
    _overrides: DeclareMacosFirewallMemberDepsOverrides,
) -> DeclareMacosFirewallMemberDeps {
    DeclareMacosFirewallMemberDeps {}
}

/// Fieldless overrides struct for [`build_declare_macos_firewall_member_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareMacosFirewallMemberParamsOverrides {}

/// Builds [`DeclareMacosFirewallMemberParams`] for unit and contract tests.
#[must_use]
pub fn build_declare_macos_firewall_member_params(
    _overrides: DeclareMacosFirewallMemberParamsOverrides,
) -> DeclareMacosFirewallMemberParams {
    DeclareMacosFirewallMemberParams {}
}

/// Optional field overrides for [`build_declare_macos_firewall_member_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareMacosFirewallMemberPayloadOverrides {
    /// Optional validated [`MacosFirewallSettings`] override.
    pub settings: Option<MacosFirewallSettings>,
}

/// Builds a valid [`DeclareMacosFirewallMemberPayload`] delegating default settings to [`build_macos_firewall_settings`].
#[must_use]
pub fn build_declare_macos_firewall_member_payload(
    overrides: DeclareMacosFirewallMemberPayloadOverrides,
) -> DeclareMacosFirewallMemberPayload {
    DeclareMacosFirewallMemberPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_macos_firewall_settings(MacosFirewallSettingsOverrides::default())
        }),
    }
}

/// Builds a real validated [`FirewallMemberDeclaration`] for `FirewallIdentifier::Macos` from [`MacosFirewallSettingsOverrides`].
#[must_use]
pub fn build_macos_firewall_member_declaration(
    overrides: MacosFirewallSettingsOverrides,
) -> FirewallMemberDeclaration {
    let deps = build_declare_macos_firewall_member_deps(
        DeclareMacosFirewallMemberDepsOverrides::default(),
    );
    let params = build_declare_macos_firewall_member_params(
        DeclareMacosFirewallMemberParamsOverrides::default(),
    );
    let payload =
        build_declare_macos_firewall_member_payload(DeclareMacosFirewallMemberPayloadOverrides {
            settings: Some(build_macos_firewall_settings(overrides)),
        });
    declare_macos_firewall_member(&deps, params, payload).unwrap_or_else(|_| {
        build_firewall_member_declaration(FirewallMemberDeclarationConstructorParamsOverrides {
            identifier: Some(MACOS_FIREWALL_DECLARATION_IDENTIFIER),
            ..FirewallMemberDeclarationConstructorParamsOverrides::default()
        })
    })
}
