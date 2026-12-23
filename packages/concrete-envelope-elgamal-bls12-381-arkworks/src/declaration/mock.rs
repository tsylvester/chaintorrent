//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParamsOverrides, build_entropy_draw_bounds,
};

use crate::settings::{
    ElgamalBls12_381ArkworksSettings, ElgamalBls12_381ArkworksSettingsOverrides,
    build_elgamal_bls12_381_arkworks_settings,
};

use super::interface::{
    DeclareMemberDeps, DeclareMemberFn, DeclareMemberParams, DeclareMemberPayload,
    DeclareMemberReturn, DeclareMemberSuccessReturn, ElgamalBls12_381ArkworksDeclaration,
    ElgamalBls12_381EntropySelection, ElgamalBls12_381HashingSelection,
    ElgamalBls12_381InnerSelections,
};

/// Optional field overrides for [`build_declare_member_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberDepsOverrides {}

/// Builds a valid fieldless [`DeclareMemberDeps`].
#[must_use]
pub const fn build_declare_member_deps(overrides: DeclareMemberDepsOverrides) -> DeclareMemberDeps {
    let DeclareMemberDepsOverrides {} = overrides;
    DeclareMemberDeps {}
}

/// Optional field overrides for [`build_declare_member_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberParamsOverrides {
    /// Optional replacement `entropy-port` member draw-width bounds (defaults to `[1, 4096]`).
    pub entropy_member_draw_bounds: Option<EntropyDrawBounds>,
}

/// Builds a valid [`DeclareMemberParams`] whose default `entropy_member_draw_bounds` encloses `[32, 64]` bytes.
#[must_use]
pub fn build_declare_member_params(overrides: DeclareMemberParamsOverrides) -> DeclareMemberParams {
    DeclareMemberParams {
        entropy_member_draw_bounds: overrides.entropy_member_draw_bounds.unwrap_or_else(|| {
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_declare_member_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberPayloadOverrides {
    /// Optional replacement admitted [`ElgamalBls12_381ArkworksSettings`].
    pub settings: Option<ElgamalBls12_381ArkworksSettings>,
}

/// Builds a valid [`DeclareMemberPayload`] defaulting to [`build_elgamal_bls12_381_arkworks_settings`].
#[must_use]
pub fn build_declare_member_payload(
    overrides: DeclareMemberPayloadOverrides,
) -> DeclareMemberPayload {
    DeclareMemberPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_elgamal_bls12_381_arkworks_settings(
                ElgamalBls12_381ArkworksSettingsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_elgamal_bls12_381_arkworks_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381ArkworksDeclarationOverrides {
    /// Optional replacement `entropy-port` member draw-width bounds enclosing `[32, 64]` bytes.
    pub entropy_member_draw_bounds: Option<EntropyDrawBounds>,
    /// Optional replacement admitted [`ElgamalBls12_381ArkworksSettings`].
    pub settings: Option<ElgamalBls12_381ArkworksSettings>,
}

/// Builds a validated [`ElgamalBls12_381ArkworksDeclaration`] exclusively through [`super::declare_member`].
#[must_use]
pub fn build_elgamal_bls12_381_arkworks_declaration(
    overrides: ElgamalBls12_381ArkworksDeclarationOverrides,
) -> ElgamalBls12_381ArkworksDeclaration {
    let deps = build_declare_member_deps(DeclareMemberDepsOverrides::default());
    let params = build_declare_member_params(DeclareMemberParamsOverrides {
        entropy_member_draw_bounds: overrides.entropy_member_draw_bounds,
    });
    let payload = build_declare_member_payload(DeclareMemberPayloadOverrides {
        settings: overrides.settings,
    });
    super::declare_member(&deps, params, payload)
        .expect("built DeclareMemberParams and DeclareMemberPayload satisfy declaration invariants")
        .declaration
}

/// Optional field overrides for [`build_elgamal_bls12_381_entropy_selection`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381EntropySelectionOverrides {
    /// Optional replacement `entropy-port` member draw-width bounds enclosing `[32, 64]` bytes.
    pub entropy_member_draw_bounds: Option<EntropyDrawBounds>,
}

/// Builds a validated [`ElgamalBls12_381EntropySelection`] via [`build_elgamal_bls12_381_arkworks_declaration`].
#[must_use]
pub fn build_elgamal_bls12_381_entropy_selection(
    overrides: ElgamalBls12_381EntropySelectionOverrides,
) -> ElgamalBls12_381EntropySelection {
    build_elgamal_bls12_381_arkworks_declaration(ElgamalBls12_381ArkworksDeclarationOverrides {
        entropy_member_draw_bounds: overrides.entropy_member_draw_bounds,
        settings: None,
    })
    .inner_selections()
    .entropy()
}

/// Optional field overrides for [`build_elgamal_bls12_381_hashing_selection`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381HashingSelectionOverrides {}

/// Builds a validated [`ElgamalBls12_381HashingSelection`] via [`build_elgamal_bls12_381_arkworks_declaration`].
#[must_use]
pub fn build_elgamal_bls12_381_hashing_selection(
    overrides: ElgamalBls12_381HashingSelectionOverrides,
) -> ElgamalBls12_381HashingSelection {
    let ElgamalBls12_381HashingSelectionOverrides {} = overrides;
    build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    )
    .inner_selections()
    .hashing()
    .clone()
}

/// Optional field overrides for [`build_elgamal_bls12_381_inner_selections`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381InnerSelectionsOverrides {
    /// Optional replacement `entropy-port` member draw-width bounds enclosing `[32, 64]` bytes.
    pub entropy_member_draw_bounds: Option<EntropyDrawBounds>,
}

/// Builds a validated [`ElgamalBls12_381InnerSelections`] via [`build_elgamal_bls12_381_arkworks_declaration`].
#[must_use]
pub fn build_elgamal_bls12_381_inner_selections(
    overrides: ElgamalBls12_381InnerSelectionsOverrides,
) -> ElgamalBls12_381InnerSelections {
    build_elgamal_bls12_381_arkworks_declaration(ElgamalBls12_381ArkworksDeclarationOverrides {
        entropy_member_draw_bounds: overrides.entropy_member_draw_bounds,
        settings: None,
    })
    .inner_selections()
    .clone()
}

/// Optional field overrides for [`build_declare_member_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberSuccessReturnOverrides {
    /// Optional replacement validated [`ElgamalBls12_381ArkworksDeclaration`].
    pub declaration: Option<ElgamalBls12_381ArkworksDeclaration>,
}

/// Builds a valid [`DeclareMemberSuccessReturn`] defaulting to [`build_elgamal_bls12_381_arkworks_declaration`].
#[must_use]
pub fn build_declare_member_success_return(
    overrides: DeclareMemberSuccessReturnOverrides,
) -> DeclareMemberSuccessReturn {
    DeclareMemberSuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_elgamal_bls12_381_arkworks_declaration(
                ElgamalBls12_381ArkworksDeclarationOverrides::default(),
            )
        }),
    }
}

/// Standalone function mock matching [`DeclareMemberFn`] and returning `Ok(build_declare_member_success_return(Default::default()))`.
pub fn mock_declare_member(
    deps: &DeclareMemberDeps,
    params: DeclareMemberParams,
    payload: DeclareMemberPayload,
) -> DeclareMemberReturn {
    let DeclareMemberDeps {} = *deps;
    let _ = (params, payload);
    Ok(build_declare_member_success_return(
        DeclareMemberSuccessReturnOverrides::default(),
    ))
}

const _: DeclareMemberFn = mock_declare_member;
