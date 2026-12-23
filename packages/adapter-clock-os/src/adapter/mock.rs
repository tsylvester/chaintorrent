//! Reusable `test-support` builders for [`super`] owned constructor parameters and [`OsClockAdapter`].

#![allow(clippy::expect_used)]

use crate::declaration::{
    OsClockDeclaration, OsClockDeclarationOverrides, build_os_clock_declaration,
};
use crate::settings::{OsClockSettings, OsClockSettingsOverrides, build_os_clock_settings};

use super::interface::{OsClockAdapter, OsClockAdapterConstructorParams};

/// Optional field overrides for [`build_os_clock_adapter_constructor_params`] and [`build_os_clock_adapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsClockAdapterConstructorParamsOverrides {
    /// Optional replacement admitted [`OsClockSettings`] (defaults to [`build_os_clock_settings`]).
    pub settings: Option<OsClockSettings>,
    /// Optional replacement validated [`OsClockDeclaration`] (defaults to [`build_os_clock_declaration`]).
    pub declaration: Option<OsClockDeclaration>,
}

/// Builds valid [`OsClockAdapterConstructorParams`] composing [`build_os_clock_settings`] and [`build_os_clock_declaration`] under a shared admitting `ClockAuthorityScope`.
#[must_use]
pub fn build_os_clock_adapter_constructor_params(
    overrides: OsClockAdapterConstructorParamsOverrides,
) -> OsClockAdapterConstructorParams {
    OsClockAdapterConstructorParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_os_clock_settings(OsClockSettingsOverrides::default())),
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_os_clock_declaration(OsClockDeclarationOverrides::default())),
    }
}

/// Builds a real [`OsClockAdapter`] via [`OsClockAdapter::try_new`] and [`build_os_clock_adapter_constructor_params`].
#[must_use]
pub fn build_os_clock_adapter(
    overrides: OsClockAdapterConstructorParamsOverrides,
) -> OsClockAdapter {
    OsClockAdapter::try_new(build_os_clock_adapter_constructor_params(overrides))
        .expect("built OsClockAdapterConstructorParams satisfy OsClockAdapter::try_new")
}
