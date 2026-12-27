//! Test-support `Overrides` structs, `build_*` builders, and standalone function mock for [`super`].

use crate::settings::{
    AuthenticodeVerifierSettings, AuthenticodeVerifierSettingsOverrides,
    build_authenticode_verifier_settings,
};

use super::interface::{
    AuthenticodeVerifierDeclaration, DeclareAuthenticodeVerifierDeps,
    DeclareAuthenticodeVerifierParams, DeclareAuthenticodeVerifierPayload,
    DeclareAuthenticodeVerifierReturn,
};

/// Test-support override struct for [`DeclareAuthenticodeVerifierPayload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareAuthenticodeVerifierPayloadOverrides {
    /// Optional replacement validated [`AuthenticodeVerifierSettings`].
    pub settings: Option<AuthenticodeVerifierSettings>,
}

/// Builds a valid [`DeclareAuthenticodeVerifierPayload`] reusing [`build_authenticode_verifier_settings`].
#[must_use]
pub fn build_declare_authenticode_verifier_payload(
    overrides: DeclareAuthenticodeVerifierPayloadOverrides,
) -> DeclareAuthenticodeVerifierPayload {
    DeclareAuthenticodeVerifierPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides::default())
        }),
    }
}

/// Test-support override struct for [`AuthenticodeVerifierDeclaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthenticodeVerifierDeclarationOverrides {
    /// Optional replacement validated [`AuthenticodeVerifierSettings`].
    pub settings: Option<AuthenticodeVerifierSettings>,
}

/// Builds a valid [`AuthenticodeVerifierDeclaration`] via [`AuthenticodeVerifierDeclaration::from_validated`] reusing [`build_authenticode_verifier_settings`].
#[must_use]
pub fn build_authenticode_verifier_declaration(
    overrides: AuthenticodeVerifierDeclarationOverrides,
) -> AuthenticodeVerifierDeclaration {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides::default())
    });
    AuthenticodeVerifierDeclaration::from_validated(settings)
}

/// Standalone function mock matching [`super::DeclareAuthenticodeVerifierFn`] returning a default built [`AuthenticodeVerifierDeclaration`].
#[must_use]
pub fn mock_declare_authenticode_verifier(
    _deps: &DeclareAuthenticodeVerifierDeps,
    _params: DeclareAuthenticodeVerifierParams,
    _payload: DeclareAuthenticodeVerifierPayload,
) -> DeclareAuthenticodeVerifierReturn {
    build_authenticode_verifier_declaration(AuthenticodeVerifierDeclarationOverrides::default())
}
