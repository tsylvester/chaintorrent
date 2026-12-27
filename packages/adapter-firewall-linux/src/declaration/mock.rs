//! Test-support `Option`-override builders for [`super`], sourcing documented test defaults from [`crate::settings::build_linux_firewall_settings`].

use firewall_port::declaration::FirewallMemberDeclaration;

use crate::settings::{
    LinuxFirewallSettings, LinuxFirewallSettingsOverrides, build_linux_firewall_settings,
};

use super::interface::{
    LinuxFirewallDeclaration, LinuxFirewallDeclarationConstructorParams,
    LinuxFirewallDeclarationDeps, LinuxFirewallDeclarationParams, LinuxFirewallDeclarationPayload,
};

/// Optional field overrides for [`build_linux_firewall_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallDeclarationConstructorParamsOverrides {
    /// Optional override for `settings`.
    pub settings: Option<LinuxFirewallSettings>,
}

/// Builds valid [`LinuxFirewallDeclarationConstructorParams`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_declaration_constructor_params(
    overrides: LinuxFirewallDeclarationConstructorParamsOverrides,
) -> LinuxFirewallDeclarationConstructorParams {
    LinuxFirewallDeclarationConstructorParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_linux_firewall_settings(LinuxFirewallSettingsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_linux_firewall_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallDeclarationDepsOverrides {}

/// Builds [`LinuxFirewallDeclarationDeps`] from defaults and overrides.
#[must_use]
pub const fn build_linux_firewall_declaration_deps(
    _overrides: LinuxFirewallDeclarationDepsOverrides,
) -> LinuxFirewallDeclarationDeps {
    LinuxFirewallDeclarationDeps {}
}

/// Optional field overrides for [`build_linux_firewall_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallDeclarationParamsOverrides {}

/// Builds [`LinuxFirewallDeclarationParams`] from defaults and overrides.
#[must_use]
pub const fn build_linux_firewall_declaration_params(
    _overrides: LinuxFirewallDeclarationParamsOverrides,
) -> LinuxFirewallDeclarationParams {
    LinuxFirewallDeclarationParams {}
}

/// Optional field overrides for [`build_linux_firewall_declaration_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallDeclarationPayloadOverrides {
    /// Optional override for `settings`.
    pub settings: Option<LinuxFirewallSettings>,
}

/// Builds valid [`LinuxFirewallDeclarationPayload`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_declaration_payload(
    overrides: LinuxFirewallDeclarationPayloadOverrides,
) -> LinuxFirewallDeclarationPayload {
    LinuxFirewallDeclarationPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_linux_firewall_settings(LinuxFirewallSettingsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_linux_firewall_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallDeclarationOverrides {
    /// Optional override for `settings`.
    pub settings: Option<LinuxFirewallSettings>,
    /// Optional override for `member_declaration`.
    pub member_declaration: Option<FirewallMemberDeclaration>,
}

/// Builds a valid [`LinuxFirewallDeclaration`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_declaration(
    overrides: LinuxFirewallDeclarationOverrides,
) -> LinuxFirewallDeclaration {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_linux_firewall_settings(LinuxFirewallSettingsOverrides::default())
    });
    match overrides.member_declaration {
        Some(member_declaration) => LinuxFirewallDeclaration {
            settings,
            member_declaration,
        },
        None => match LinuxFirewallDeclaration::try_new(LinuxFirewallDeclarationConstructorParams {
            settings,
        }) {
            Ok(declaration) => declaration,
            Err(_) => {
                unreachable!("build_linux_firewall_declaration received invalid test settings")
            }
        },
    }
}
