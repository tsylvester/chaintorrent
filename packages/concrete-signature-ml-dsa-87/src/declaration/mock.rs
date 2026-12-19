//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] (`CR-03`).

use crate::settings::{MlDsa87Settings, MlDsa87SettingsParamsOverrides, build_ml_dsa_87_settings};

use super::interface::{
    MlDsa87Declaration, MlDsa87DeclarationFromSettingsParams, MlDsa87DeclarationParams,
};

/// Unit overrides struct for [`build_ml_dsa_87_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87DeclarationParamsOverrides;

/// Builds [`MlDsa87DeclarationParams`].
#[must_use]
pub fn build_ml_dsa_87_declaration_params(
    _overrides: MlDsa87DeclarationParamsOverrides,
) -> MlDsa87DeclarationParams {
    MlDsa87DeclarationParams {}
}

/// Optional field overrides for [`build_ml_dsa_87_declaration_from_settings_params`] and [`build_ml_dsa_87_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87DeclarationFromSettingsParamsOverrides {
    /// Optional replacement sealed [`MlDsa87Settings`] value.
    pub settings: Option<MlDsa87Settings>,
}

/// Builds valid [`MlDsa87DeclarationFromSettingsParams`].
#[must_use]
pub fn build_ml_dsa_87_declaration_from_settings_params(
    overrides: MlDsa87DeclarationFromSettingsParamsOverrides,
) -> MlDsa87DeclarationFromSettingsParams {
    MlDsa87DeclarationFromSettingsParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_ml_dsa_87_settings(MlDsa87SettingsParamsOverrides)),
    }
}

/// Builds a validated static [`MlDsa87Declaration`] instance.
#[must_use]
pub fn build_ml_dsa_87_declaration(
    overrides: MlDsa87DeclarationFromSettingsParamsOverrides,
) -> MlDsa87Declaration {
    MlDsa87Declaration::from_settings(build_ml_dsa_87_declaration_from_settings_params(overrides))
}
