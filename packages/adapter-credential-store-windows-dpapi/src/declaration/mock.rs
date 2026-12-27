//! Test-support builders for [`super`] four-slot declaration construction.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_principal_id,
};

use crate::settings::{
    WindowsDpapiSettings, WindowsDpapiSettingsOverrides, build_windows_dpapi_settings,
};

use super::interface::{
    BuildWindowsDpapiDeclarationDeps, BuildWindowsDpapiDeclarationParams,
    BuildWindowsDpapiDeclarationPayload,
};

/// Builds the fieldless [`BuildWindowsDpapiDeclarationDeps`] collaborator handle.
#[must_use]
pub const fn build_windows_dpapi_declaration_deps() -> BuildWindowsDpapiDeclarationDeps {
    BuildWindowsDpapiDeclarationDeps {}
}

/// Builds the fieldless [`BuildWindowsDpapiDeclarationParams`] parameter handle.
#[must_use]
pub const fn build_windows_dpapi_declaration_params() -> BuildWindowsDpapiDeclarationParams {
    BuildWindowsDpapiDeclarationParams {}
}

/// Field-by-field overrides for [`build_windows_dpapi_declaration_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildWindowsDpapiDeclarationPayloadOverrides {
    /// Optional replacement [`WindowsDpapiSettings`] record.
    pub settings: Option<WindowsDpapiSettings>,
    /// Optional replacement ordered holder principal allowlist.
    pub authorized_principals: Option<BTreeSet<PrincipalId>>,
}

/// Builds a valid [`BuildWindowsDpapiDeclarationPayload`] defaulting to [`build_windows_dpapi_settings`] and a single-element principal set from [`build_principal_id`].
#[must_use]
pub fn build_windows_dpapi_declaration_payload(
    overrides: BuildWindowsDpapiDeclarationPayloadOverrides,
) -> BuildWindowsDpapiDeclarationPayload {
    let settings = overrides
        .settings
        .unwrap_or_else(|| build_windows_dpapi_settings(WindowsDpapiSettingsOverrides::default()));
    let authorized_principals = overrides.authorized_principals.unwrap_or_else(|| {
        BTreeSet::from([build_principal_id(
            PrincipalIdConstructorParamsOverrides::default(),
        )])
    });
    BuildWindowsDpapiDeclarationPayload {
        settings,
        authorized_principals,
    }
}
