//! Reusable `test-support` `Overrides`, `build_*` builders, and standalone function mock for [`super`].

use crate::settings::{
    SigstoreVerifierSettings, SigstoreVerifierSettingsConstructorParamsOverrides,
    build_sigstore_verifier_settings,
};

use super::interface::{
    SigstoreVerifierDeclaration, SigstoreVerifierDeclarationDeps,
    SigstoreVerifierDeclarationParams, SigstoreVerifierDeclarationPayload,
    SigstoreVerifierDeclarationReturn, ValidatedSigstoreDeclarationParams,
};

/// Optional field overrides for [`build_validated_sigstore_declaration_params`] and [`build_sigstore_verifier_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedSigstoreDeclarationParamsOverrides {
    /// Optional replacement validated [`SigstoreVerifierSettings`].
    pub settings: Option<SigstoreVerifierSettings>,
}

/// Builds valid [`ValidatedSigstoreDeclarationParams`] seeded with built [`SigstoreVerifierSettings`] defaults.
#[must_use]
pub fn build_validated_sigstore_declaration_params(
    overrides: ValidatedSigstoreDeclarationParamsOverrides,
) -> ValidatedSigstoreDeclarationParams {
    ValidatedSigstoreDeclarationParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_sigstore_verifier_settings(
                SigstoreVerifierSettingsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a real [`SigstoreVerifierDeclaration`] via [`SigstoreVerifierDeclaration::from_validated`].
#[must_use]
pub fn build_sigstore_verifier_declaration(
    overrides: ValidatedSigstoreDeclarationParamsOverrides,
) -> SigstoreVerifierDeclaration {
    SigstoreVerifierDeclaration::from_validated(build_validated_sigstore_declaration_params(
        overrides,
    ))
}

/// Fieldless overrides struct for [`build_sigstore_verifier_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigstoreVerifierDeclarationDepsOverrides {}

/// Builds [`SigstoreVerifierDeclarationDeps`].
#[must_use]
pub const fn build_sigstore_verifier_declaration_deps(
    _overrides: SigstoreVerifierDeclarationDepsOverrides,
) -> SigstoreVerifierDeclarationDeps {
    SigstoreVerifierDeclarationDeps {}
}

/// Fieldless overrides struct for [`build_sigstore_verifier_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigstoreVerifierDeclarationParamsOverrides {}

/// Builds [`SigstoreVerifierDeclarationParams`].
#[must_use]
pub const fn build_sigstore_verifier_declaration_params(
    _overrides: SigstoreVerifierDeclarationParamsOverrides,
) -> SigstoreVerifierDeclarationParams {
    SigstoreVerifierDeclarationParams {}
}

/// Optional field overrides for [`build_sigstore_verifier_declaration_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigstoreVerifierDeclarationPayloadOverrides {
    /// Optional replacement validated [`SigstoreVerifierSettings`].
    pub settings: Option<SigstoreVerifierSettings>,
}

/// Builds valid [`SigstoreVerifierDeclarationPayload`] seeded with built [`SigstoreVerifierSettings`] defaults.
#[must_use]
pub fn build_sigstore_verifier_declaration_payload(
    overrides: SigstoreVerifierDeclarationPayloadOverrides,
) -> SigstoreVerifierDeclarationPayload {
    SigstoreVerifierDeclarationPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_sigstore_verifier_settings(
                SigstoreVerifierSettingsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Standalone function mock matching [`super::SigstoreVerifierDeclarationFn`], returning built defaults.
#[must_use]
pub fn mock_sigstore_verifier_declaration(
    _deps: &SigstoreVerifierDeclarationDeps,
    _params: SigstoreVerifierDeclarationParams,
    _payload: SigstoreVerifierDeclarationPayload,
) -> SigstoreVerifierDeclarationReturn {
    build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides::default())
}
