//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders alongside the
//! production-typed [`mock_declare_aes_256_ctr`] function mock for [`super`] (`CR-01`).

#![allow(clippy::expect_used)]

use crate::settings::{Aes256CtrSettings, Aes256CtrSettingsOverrides, build_aes_256_ctr_settings};

use super::interface::{
    Aes256CtrDeclaration, DeclareAes256CtrDeps, DeclareAes256CtrFn, DeclareAes256CtrParams,
    DeclareAes256CtrPayload, DeclareAes256CtrReturn, DeclareAes256CtrSuccessReturn,
};

/// Optional field overrides for [`build_declare_aes_256_ctr_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareAes256CtrDepsOverrides {}

/// Builds a valid fieldless [`DeclareAes256CtrDeps`] instance.
#[must_use]
pub const fn build_declare_aes_256_ctr_deps(
    overrides: DeclareAes256CtrDepsOverrides,
) -> DeclareAes256CtrDeps {
    let DeclareAes256CtrDepsOverrides {} = overrides;
    DeclareAes256CtrDeps {}
}

/// Optional field overrides for [`build_declare_aes_256_ctr_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareAes256CtrParamsOverrides {}

/// Builds a valid fieldless [`DeclareAes256CtrParams`] instance.
#[must_use]
pub const fn build_declare_aes_256_ctr_params(
    overrides: DeclareAes256CtrParamsOverrides,
) -> DeclareAes256CtrParams {
    let DeclareAes256CtrParamsOverrides {} = overrides;
    DeclareAes256CtrParams {}
}

/// Optional field overrides for [`build_declare_aes_256_ctr_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareAes256CtrPayloadOverrides {
    /// Optional replacement admitted [`Aes256CtrSettings`] value.
    pub settings: Option<Aes256CtrSettings>,
}

/// Builds a valid [`DeclareAes256CtrPayload`], defaulting `settings` through
/// [`build_aes_256_ctr_settings`].
#[must_use]
pub fn build_declare_aes_256_ctr_payload(
    overrides: DeclareAes256CtrPayloadOverrides,
) -> DeclareAes256CtrPayload {
    DeclareAes256CtrPayload {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_aes_256_ctr_settings(Aes256CtrSettingsOverrides::default())),
    }
}

/// Optional field overrides for [`build_aes_256_ctr_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256CtrDeclarationOverrides {
    /// Optional replacement admitted [`Aes256CtrSettings`] value passed into
    /// [`super::declare_aes_256_ctr`].
    pub settings: Option<Aes256CtrSettings>,
}

/// Builds a valid [`Aes256CtrDeclaration`] exclusively through [`super::declare_aes_256_ctr`].
#[must_use]
pub fn build_aes_256_ctr_declaration(
    overrides: Aes256CtrDeclarationOverrides,
) -> Aes256CtrDeclaration {
    let deps = build_declare_aes_256_ctr_deps(DeclareAes256CtrDepsOverrides::default());
    let params = build_declare_aes_256_ctr_params(DeclareAes256CtrParamsOverrides::default());
    let payload = build_declare_aes_256_ctr_payload(DeclareAes256CtrPayloadOverrides {
        settings: overrides.settings,
    });
    super::declare_aes_256_ctr(&deps, params, payload)
        .expect("admitted Aes256CtrSettings must produce a valid Aes256CtrDeclaration")
        .declaration
}

/// Optional field overrides for [`build_declare_aes_256_ctr_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareAes256CtrSuccessReturnOverrides {
    /// Optional replacement bound [`Aes256CtrDeclaration`].
    pub declaration: Option<Aes256CtrDeclaration>,
}

/// Builds a valid [`DeclareAes256CtrSuccessReturn`], defaulting `declaration` through
/// [`build_aes_256_ctr_declaration`].
#[must_use]
pub fn build_declare_aes_256_ctr_success_return(
    overrides: DeclareAes256CtrSuccessReturnOverrides,
) -> DeclareAes256CtrSuccessReturn {
    DeclareAes256CtrSuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default())
        }),
    }
}

/// Production-typed standalone function mock implementing [`DeclareAes256CtrFn`] with identical
/// signature and zero extra parameters, returning
/// `Ok(build_declare_aes_256_ctr_success_return(Default::default()))`.
pub fn mock_declare_aes_256_ctr(
    deps: &DeclareAes256CtrDeps,
    params: DeclareAes256CtrParams,
    payload: DeclareAes256CtrPayload,
) -> DeclareAes256CtrReturn {
    let DeclareAes256CtrDeps {} = *deps;
    let DeclareAes256CtrParams {} = params;
    let _ = payload;
    Ok(build_declare_aes_256_ctr_success_return(
        DeclareAes256CtrSuccessReturnOverrides::default(),
    ))
}

const _: DeclareAes256CtrFn = mock_declare_aes_256_ctr;
