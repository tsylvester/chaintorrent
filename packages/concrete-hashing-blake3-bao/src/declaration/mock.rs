//! Reusable `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use hashing_port::declaration::HashingMemberDeclaration;

use crate::settings::{Blake3BaoSettings, Blake3BaoSettingsOverrides, build_blake3_bao_settings};

use super::interface::{
    Blake3BaoDeclarationDeps, Blake3BaoDeclarationFn, Blake3BaoDeclarationParams,
    Blake3BaoDeclarationPayload, Blake3BaoDeclarationReturn, Blake3BaoDeclarationSuccessReturn,
};

/// Optional field overrides for [`build_blake3_bao_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blake3BaoDeclarationDepsOverrides {}

/// Builds a valid fieldless [`Blake3BaoDeclarationDeps`] value.
#[must_use]
pub const fn build_blake3_bao_declaration_deps(
    overrides: Blake3BaoDeclarationDepsOverrides,
) -> Blake3BaoDeclarationDeps {
    let Blake3BaoDeclarationDepsOverrides {} = overrides;
    Blake3BaoDeclarationDeps {}
}

/// Optional field overrides for [`build_blake3_bao_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blake3BaoDeclarationParamsOverrides {}

/// Builds a valid fieldless [`Blake3BaoDeclarationParams`] value.
#[must_use]
pub const fn build_blake3_bao_declaration_params(
    overrides: Blake3BaoDeclarationParamsOverrides,
) -> Blake3BaoDeclarationParams {
    let Blake3BaoDeclarationParamsOverrides {} = overrides;
    Blake3BaoDeclarationParams {}
}

/// Optional field overrides for [`build_blake3_bao_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blake3BaoDeclarationPayloadOverrides {
    /// Optional replacement admitted [`Blake3BaoSettings`] token.
    pub settings: Option<Blake3BaoSettings>,
}

/// Builds a valid [`Blake3BaoDeclarationPayload`] defaulting `settings` through
/// [`build_blake3_bao_settings`].
#[must_use]
pub fn build_blake3_bao_declaration_payload(
    overrides: Blake3BaoDeclarationPayloadOverrides,
) -> Blake3BaoDeclarationPayload {
    Blake3BaoDeclarationPayload {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_blake3_bao_settings(Blake3BaoSettingsOverrides::default())),
    }
}

/// Optional field overrides for [`build_blake3_bao_declaration_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blake3BaoDeclarationSuccessReturnOverrides {
    /// Optional replacement validated [`HashingMemberDeclaration`].
    pub declaration: Option<HashingMemberDeclaration>,
}

/// Builds a valid [`Blake3BaoDeclarationSuccessReturn`] defaulting `declaration` through
/// [`super::blake3_bao_declaration`].
#[must_use]
pub fn build_blake3_bao_declaration_success_return(
    overrides: Blake3BaoDeclarationSuccessReturnOverrides,
) -> Blake3BaoDeclarationSuccessReturn {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        let deps = build_blake3_bao_declaration_deps(Blake3BaoDeclarationDepsOverrides::default());
        let params =
            build_blake3_bao_declaration_params(Blake3BaoDeclarationParamsOverrides::default());
        let payload =
            build_blake3_bao_declaration_payload(Blake3BaoDeclarationPayloadOverrides::default());
        super::blake3_bao_declaration(&deps, params, payload)
            .expect("static BLAKE3/Bao member declaration constants must be admitted")
            .declaration
    });
    Blake3BaoDeclarationSuccessReturn { declaration }
}

/// Standalone function mock conforming to [`Blake3BaoDeclarationFn`] with zero extra parameters.
pub fn mock_blake3_bao_declaration(
    deps: &Blake3BaoDeclarationDeps,
    params: Blake3BaoDeclarationParams,
    payload: Blake3BaoDeclarationPayload,
) -> Blake3BaoDeclarationReturn {
    let Blake3BaoDeclarationDeps {} = *deps;
    let Blake3BaoDeclarationParams {} = params;
    let _settings = payload.settings;
    Ok(build_blake3_bao_declaration_success_return(
        Blake3BaoDeclarationSuccessReturnOverrides::default(),
    ))
}

const _: Blake3BaoDeclarationFn = mock_blake3_bao_declaration;
