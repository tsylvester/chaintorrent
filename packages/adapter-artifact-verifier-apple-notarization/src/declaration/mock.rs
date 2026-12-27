//! Reusable `test-support` builders and standalone function mock for [`super`].

use crate::settings::{
    AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsConstructorParamsOverrides,
    build_apple_notarization_verifier_settings,
};

use super::interface::{
    AppleNotarizationDeclarationDeps, AppleNotarizationDeclarationParams,
    AppleNotarizationDeclarationPayload, AppleNotarizationDeclarationReturn,
    AppleNotarizationMemberDeclaration, AppleNotarizationMemberDeclarationParams,
};

/// Overrides struct for [`build_apple_notarization_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationDeclarationDepsOverrides {}

/// Builds a valid fieldless [`AppleNotarizationDeclarationDeps`].
#[must_use]
pub fn build_apple_notarization_declaration_deps(
    _overrides: AppleNotarizationDeclarationDepsOverrides,
) -> AppleNotarizationDeclarationDeps {
    AppleNotarizationDeclarationDeps::empty()
}

/// Overrides struct for [`build_apple_notarization_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationDeclarationParamsOverrides {}

/// Builds a valid fieldless [`AppleNotarizationDeclarationParams`].
#[must_use]
pub fn build_apple_notarization_declaration_params(
    _overrides: AppleNotarizationDeclarationParamsOverrides,
) -> AppleNotarizationDeclarationParams {
    AppleNotarizationDeclarationParams::empty()
}

/// Overrides struct for [`build_apple_notarization_declaration_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationDeclarationPayloadOverrides {
    /// Optional override for `settings`.
    pub settings: Option<AppleNotarizationVerifierSettings>,
}

/// Builds a valid [`AppleNotarizationDeclarationPayload`] reusing [`build_apple_notarization_verifier_settings`].
#[must_use]
pub fn build_apple_notarization_declaration_payload(
    overrides: AppleNotarizationDeclarationPayloadOverrides,
) -> AppleNotarizationDeclarationPayload {
    AppleNotarizationDeclarationPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_apple_notarization_verifier_settings(
                AppleNotarizationVerifierSettingsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Overrides struct for [`build_apple_notarization_member_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationMemberDeclarationParamsOverrides {
    /// Optional override for `settings`.
    pub settings: Option<AppleNotarizationVerifierSettings>,
}

/// Builds a valid [`AppleNotarizationMemberDeclarationParams`] reusing [`build_apple_notarization_verifier_settings`].
#[must_use]
pub fn build_apple_notarization_member_declaration_params(
    overrides: AppleNotarizationMemberDeclarationParamsOverrides,
) -> AppleNotarizationMemberDeclarationParams {
    AppleNotarizationMemberDeclarationParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_apple_notarization_verifier_settings(
                AppleNotarizationVerifierSettingsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Overrides struct for [`build_apple_notarization_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationMemberDeclarationOverrides {
    /// Optional override for `settings`.
    pub settings: Option<AppleNotarizationVerifierSettings>,
}

/// Builds a valid [`AppleNotarizationMemberDeclaration`] reusing [`build_apple_notarization_verifier_settings`].
#[must_use]
pub fn build_apple_notarization_member_declaration(
    overrides: AppleNotarizationMemberDeclarationOverrides,
) -> AppleNotarizationMemberDeclaration {
    let params = build_apple_notarization_member_declaration_params(
        AppleNotarizationMemberDeclarationParamsOverrides {
            settings: overrides.settings,
        },
    );
    AppleNotarizationMemberDeclaration::from_validated_settings(params)
}

/// Production-typed standalone function mock implementing the [`super::AppleNotarizationDeclarationFn`] contract.
#[must_use]
pub fn mock_declare_apple_notarization_verifier(
    _deps: &AppleNotarizationDeclarationDeps,
    _params: AppleNotarizationDeclarationParams,
    payload: AppleNotarizationDeclarationPayload,
) -> AppleNotarizationDeclarationReturn {
    build_apple_notarization_member_declaration(AppleNotarizationMemberDeclarationOverrides {
        settings: Some(payload.settings),
    })
}
