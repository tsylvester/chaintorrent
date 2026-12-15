//! Reusable `test-support` owned-object builders for [`super`] composition-root constructor parameters and [`OsEntropyAdapter`] instances.

#![allow(clippy::expect_used)]

use crate::declaration::{
    OsEntropyDeclaration, OsEntropyDeclarationConstructorParamsOverrides,
    OsEntropyDeclarationScope, build_os_entropy_declaration,
};
use crate::settings::{
    OsEntropySettings, OsEntropySettingsConstructorParamsOverrides, build_os_entropy_settings,
};

use super::interface::{OsEntropyAdapter, OsEntropyAdapterConstructorParams};

/// Optional field overrides for [`build_os_entropy_adapter_constructor_params`] and [`build_os_entropy_adapter`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OsEntropyAdapterConstructorParamsOverrides {
    /// Optional replacement admitted holder-scoped [`OsEntropySettings`].
    pub settings: Option<OsEntropySettings>,
    /// Optional replacement pre-fold [`OsEntropyDeclaration`] enclosing `settings`.
    pub declaration: Option<OsEntropyDeclaration>,
}

/// Builds valid [`OsEntropyAdapterConstructorParams`] defaulting `settings` to [`build_os_entropy_settings`] (`32..=64`) and deriving matching [`OsEntropyDeclarationScope::AdmittedSettings`] whenever `overrides.declaration` is `None`.
#[must_use]
pub fn build_os_entropy_adapter_constructor_params(
    overrides: OsEntropyAdapterConstructorParamsOverrides,
) -> OsEntropyAdapterConstructorParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides::default())
    });
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides {
            scope: Some(OsEntropyDeclarationScope::AdmittedSettings { settings }),
        })
    });
    OsEntropyAdapterConstructorParams {
        settings,
        declaration,
    }
}

/// Builds a real validated holder-scoped [`OsEntropyAdapter`] via [`OsEntropyAdapter::try_new`] defaulting to the interior `32..=64` holder scope.
#[must_use]
pub fn build_os_entropy_adapter(
    overrides: OsEntropyAdapterConstructorParamsOverrides,
) -> OsEntropyAdapter {
    OsEntropyAdapter::try_new(build_os_entropy_adapter_constructor_params(overrides))
        .expect("built OsEntropyAdapterConstructorParams enclose settings within declaration")
}
