//! Reusable `test-support` constructor-parameter overrides, params builder, and real-instance
//! declaration builder for [`super`] (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use crate::settings::{P256Settings, build_p256_settings};

use super::interface::{P256Declaration, P256DeclarationParams};

/// Optional field overrides for [`build_p256_declaration_params`] and
/// [`build_p256_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256DeclarationParamsOverrides {
    /// Optional replacement admitted [`P256Settings`] token from [`crate::settings`].
    pub settings: Option<P256Settings>,
}

/// Builds a valid [`P256DeclarationParams`] defaulting `settings` via
/// [`crate::settings::build_p256_settings`] (`CR-03`, `LC08`).
#[must_use]
pub fn build_p256_declaration_params(
    overrides: P256DeclarationParamsOverrides,
) -> P256DeclarationParams {
    P256DeclarationParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_p256_settings(Default::default())),
    }
}

/// Builds a real [`P256Declaration`] instance by delegating to [`P256Declaration::new`] over
/// [`build_p256_declaration_params`] (`CR-03`, `IW-07`, `LC-13`, `LC08`).
#[must_use]
pub fn build_p256_declaration(overrides: P256DeclarationParamsOverrides) -> P256Declaration {
    P256Declaration::new(build_p256_declaration_params(overrides))
}
