//! Reusable `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use crate::settings::{
    Blake3KeyedSettings, Blake3KeyedSettingsOverrides, build_blake3_keyed_settings,
};

use super::interface::{
    Blake3KeyedKdfDeclaration, DeclareMemberDeps, DeclareMemberFn, DeclareMemberParams,
    DeclareMemberPayload, DeclareMemberReturn, DeclareMemberSuccessReturn,
};

/// Optional field overrides for [`build_declare_member_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareMemberDepsOverrides {}

/// Builds a valid fieldless [`DeclareMemberDeps`] instance.
#[must_use]
pub const fn build_declare_member_deps(overrides: DeclareMemberDepsOverrides) -> DeclareMemberDeps {
    let DeclareMemberDepsOverrides {} = overrides;
    DeclareMemberDeps {}
}

/// Optional field overrides for [`build_declare_member_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareMemberParamsOverrides {}

/// Builds a valid fieldless [`DeclareMemberParams`] instance.
#[must_use]
pub const fn build_declare_member_params(
    overrides: DeclareMemberParamsOverrides,
) -> DeclareMemberParams {
    let DeclareMemberParamsOverrides {} = overrides;
    DeclareMemberParams {}
}

/// Optional field overrides for [`build_declare_member_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberPayloadOverrides {
    /// Optional replacement admitted [`Blake3KeyedSettings`] value.
    pub settings: Option<Blake3KeyedSettings>,
}

/// Builds a valid [`DeclareMemberPayload`] defaulting `settings` through
/// [`build_blake3_keyed_settings`].
#[must_use]
pub fn build_declare_member_payload(
    overrides: DeclareMemberPayloadOverrides,
) -> DeclareMemberPayload {
    DeclareMemberPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_blake3_keyed_settings(Blake3KeyedSettingsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_blake3_keyed_kdf_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Blake3KeyedKdfDeclarationOverrides {
    /// Optional replacement admitted [`Blake3KeyedSettings`] value passed to
    /// [`super::declare_member`].
    pub settings: Option<Blake3KeyedSettings>,
}

/// Builds a validated [`Blake3KeyedKdfDeclaration`] through [`super::declare_member`] over
/// admitted [`Blake3KeyedSettings`].
#[must_use]
pub fn build_blake3_keyed_kdf_declaration(
    overrides: Blake3KeyedKdfDeclarationOverrides,
) -> Blake3KeyedKdfDeclaration {
    let deps = build_declare_member_deps(DeclareMemberDepsOverrides::default());
    let params = build_declare_member_params(DeclareMemberParamsOverrides::default());
    let payload = build_declare_member_payload(DeclareMemberPayloadOverrides {
        settings: overrides.settings,
    });
    super::declare_member(&deps, params, payload)
        .expect("admitted Blake3KeyedSettings must assemble a valid Blake3KeyedKdfDeclaration")
        .declaration
}

/// Optional field overrides for [`build_declare_member_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberSuccessReturnOverrides {
    /// Optional replacement validated [`Blake3KeyedKdfDeclaration`].
    pub declaration: Option<Blake3KeyedKdfDeclaration>,
}

/// Builds a valid [`DeclareMemberSuccessReturn`] defaulting `declaration` through
/// [`build_blake3_keyed_kdf_declaration`].
#[must_use]
pub fn build_declare_member_success_return(
    overrides: DeclareMemberSuccessReturnOverrides,
) -> DeclareMemberSuccessReturn {
    DeclareMemberSuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default())
        }),
    }
}

/// Production-typed standalone function mock conforming to [`DeclareMemberFn`] with zero extra
/// parameters.
pub fn mock_declare_member(
    deps: &DeclareMemberDeps,
    params: DeclareMemberParams,
    payload: DeclareMemberPayload,
) -> DeclareMemberReturn {
    let DeclareMemberDeps {} = *deps;
    let DeclareMemberParams {} = params;
    let _settings = payload.settings;
    Ok(build_declare_member_success_return(
        DeclareMemberSuccessReturnOverrides::default(),
    ))
}

const _: DeclareMemberFn = mock_declare_member;
