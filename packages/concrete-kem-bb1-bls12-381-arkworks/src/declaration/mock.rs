//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParamsOverrides, build_entropy_draw_bounds,
};

use crate::settings::{
    Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsOverrides,
    build_bb1_bls12_381_arkworks_settings,
};

use super::declare_bb1_bls12_381_arkworks_member;
use super::interface::{
    Bb1Bls12_381ArkworksDeclaration, Bb1Bls12_381ArkworksDeclarationDeps,
    Bb1Bls12_381ArkworksDeclarationParams, Bb1Bls12_381ArkworksDeclarationReturn,
    Bb1Bls12_381ArkworksInnerSelections,
};

/// Builds a valid fieldless [`Bb1Bls12_381ArkworksDeclarationDeps`] instance.
#[must_use]
pub const fn build_bb1_bls12_381_arkworks_declaration_deps() -> Bb1Bls12_381ArkworksDeclarationDeps
{
    Bb1Bls12_381ArkworksDeclarationDeps {}
}

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksDeclarationParamsOverrides {
    /// Optional replacement `entropy-port` member draw bounds.
    pub entropy_member_draw_bounds: Option<EntropyDrawBounds>,
}

/// Builds a valid [`Bb1Bls12_381ArkworksDeclarationParams`] instance defaulting to family-domain `[1, 4096]` draw bounds.
#[must_use]
pub fn build_bb1_bls12_381_arkworks_declaration_params(
    overrides: Bb1Bls12_381ArkworksDeclarationParamsOverrides,
) -> Bb1Bls12_381ArkworksDeclarationParams {
    Bb1Bls12_381ArkworksDeclarationParams {
        entropy_member_draw_bounds: overrides.entropy_member_draw_bounds.unwrap_or_else(|| {
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a valid [`Bb1Bls12_381ArkworksDeclaration`] via [`declare_bb1_bls12_381_arkworks_member`].
#[must_use]
pub fn build_bb1_bls12_381_arkworks_declaration() -> Bb1Bls12_381ArkworksDeclaration {
    let deps = build_bb1_bls12_381_arkworks_declaration_deps();
    let params = build_bb1_bls12_381_arkworks_declaration_params(
        Bb1Bls12_381ArkworksDeclarationParamsOverrides::default(),
    );
    let settings =
        build_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsOverrides::default());
    declare_bb1_bls12_381_arkworks_member(&deps, params, settings)
        .expect("default family entropy bounds and admitted zero settings construct a valid Bb1Bls12_381ArkworksDeclaration")
}

/// Builds a valid [`Bb1Bls12_381ArkworksInnerSelections`] record projected from [`build_bb1_bls12_381_arkworks_declaration`].
#[must_use]
pub fn build_bb1_bls12_381_arkworks_inner_selections() -> Bb1Bls12_381ArkworksInnerSelections {
    build_bb1_bls12_381_arkworks_declaration()
        .inner_selections()
        .clone()
}

/// Standalone function mock matching [`super::Bb1Bls12_381ArkworksDeclarationFn`] and returning built declaration defaults.
pub fn mock_declare_bb1_bls12_381_arkworks_member(
    deps: &Bb1Bls12_381ArkworksDeclarationDeps,
    params: Bb1Bls12_381ArkworksDeclarationParams,
    payload: Bb1Bls12_381ArkworksSettings,
) -> Bb1Bls12_381ArkworksDeclarationReturn {
    let Bb1Bls12_381ArkworksDeclarationDeps {} = *deps;
    let _ = params;
    let _ = payload;
    Ok(build_bb1_bls12_381_arkworks_declaration())
}
