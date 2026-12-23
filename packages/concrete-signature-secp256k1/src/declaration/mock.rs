//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] (`CR-03`, `IW-07`, `LC-13`, `X33`).

use crate::settings::{Secp256k1Settings, Secp256k1SettingsOverrides, build_secp256k1_settings};

use super::interface::{Secp256k1Declaration, Secp256k1DeclarationParams};

/// Optional field overrides for [`build_secp256k1_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1DeclarationParamsOverrides {
    /// Optional replacement admitted [`Secp256k1Settings`] value.
    pub settings: Option<Secp256k1Settings>,
}

/// Builds a valid [`Secp256k1DeclarationParams`] value defaulting `settings` via [`build_secp256k1_settings`] (`CR-03`, `IW-07`, `LC-13`, `X33`).
#[must_use]
pub fn build_secp256k1_declaration_params(
    overrides: Secp256k1DeclarationParamsOverrides,
) -> Secp256k1DeclarationParams {
    Secp256k1DeclarationParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_secp256k1_settings(Secp256k1SettingsOverrides::default())),
    }
}

/// Optional field overrides for [`build_secp256k1_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1DeclarationOverrides {
    /// Optional replacement admitted [`Secp256k1Settings`] value.
    pub settings: Option<Secp256k1Settings>,
}

/// Builds a valid [`Secp256k1Declaration`] value via [`Secp256k1Declaration::new`] and [`build_secp256k1_declaration_params`] (`CR-03`, `IW-07`, `LC-13`, `X33`).
#[must_use]
pub fn build_secp256k1_declaration(
    overrides: Secp256k1DeclarationOverrides,
) -> Secp256k1Declaration {
    Secp256k1Declaration::new(build_secp256k1_declaration_params(
        Secp256k1DeclarationParamsOverrides {
            settings: overrides.settings,
        },
    ))
}
